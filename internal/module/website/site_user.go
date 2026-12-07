//go:build unix

package website

import (
	"context"
	"fmt"
	"os"
	osuser "os/user"
	"path/filepath"
	"regexp"
	"strconv"
	"strings"
	"syscall"
	"time"

	"github.com/NotPeppa/ZeroPanel/internal/store"
	"github.com/NotPeppa/ZeroPanel/internal/system"
	sysExec "github.com/NotPeppa/ZeroPanel/internal/system/exec"
)

var nonIdentCharsRe = regexp.MustCompile(`[^a-z0-9]+`)

// DeriveDefaultSiteUser generates a clean `zp_<domain>` username (<= 28 chars) per §9.3.1.
func DeriveDefaultSiteUser(primaryDomain string) string {
	d := strings.ToLower(strings.TrimSpace(primaryDomain))
	d = strings.TrimPrefix(d, "*.")
	d = strings.TrimPrefix(d, "www.")
	slug := strings.Trim(nonIdentCharsRe.ReplaceAllString(d, "_"), "_")
	if slug == "" {
		slug = "site"
	}
	if len(slug) > 24 {
		slug = strings.TrimRight(slug[:24], "_")
	}
	return "zp_" + slug
}

// EnsureSiteUser enforces §9.3.1: default isolated zp_<site>, allow shared/imported users, block root/webserver/system users.
func EnsureSiteUser(ctx context.Context, plat system.Platform, st *store.Store, requestedUser, primaryDomain string) (string, error) {
	username := strings.TrimSpace(requestedUser)
	if username == "" {
		username = DeriveDefaultSiteUser(primaryDomain)
	}

	// Hard Core enforcement: never allow root, nginx, www-data, caddy, zeropanel, or uid < 1000 non-zp_*
	if err := plat.Users().ValidateSiteUser(username); err != nil {
		return "", err
	}

	isPanelManaged := strings.HasPrefix(username, "zp_")
	uid, gid := -1, -1

	if os.Geteuid() == 0 {
		if isPanelManaged {
			sysU, err := plat.Users().EnsureSystemUser(username)
			if err != nil {
				return "", err
			}
			uid, gid = sysU.UID, sysU.GID
		} else {
			sysU, err := plat.Users().Lookup(username)
			if err != nil {
				return "", fmt.Errorf("指定的已有系统用户 %q 不存在", username)
			}
			uid, gid = sysU.UID, sysU.GID
		}
	} else if existingRec, err := st.GetSiteUser(ctx, username); err == nil {
		isPanelManaged = existingRec.ManagedByPanel
		uid, gid = existingRec.UID, existingRec.GID
	}

	if err := st.UpsertSiteUser(ctx, &store.SiteUserRecord{
		Username:       username,
		UID:            uid,
		GID:            gid,
		ManagedByPanel: isPanelManaged,
	}); err != nil {
		return "", err
	}
	return username, nil
}

// RecycleSiteUserIfUnused deletes a panel-created zp_* user ONLY when no remaining sites reference it (§9.3.1).
func RecycleSiteUserIfUnused(ctx context.Context, plat system.Platform, runner *sysExec.Runner, st *store.Store, username string) {
	if username == "" {
		return
	}
	rec, err := st.GetSiteUser(ctx, username)
	if err != nil || !rec.ManagedByPanel {
		return
	}
	count, err := st.CountSitesByUser(ctx, username)
	if err != nil || count > 0 {
		return
	}
	if os.Geteuid() == 0 && runner != nil {
		if plat.Info().Family == "alpine" {
			_, _ = runner.Run(ctx, 10*time.Second, "deluser", username)
		} else {
			_, _ = runner.Run(ctx, 10*time.Second, "userdel", username)
		}
	}
	_ = st.DeleteSiteUser(ctx, username)
}

type PermissionReport struct {
	RootDir         string `json:"root_dir"`
	SiteUser        string `json:"site_user"`
	TotalScanned    int    `json:"total_scanned"`
	MismatchedMode  int    `json:"mismatched_mode"`
	MismatchedOwner int    `json:"mismatched_owner"`
	RootOwnedFiles  int    `json:"root_owned_files"`
	FixedCount      int    `json:"fixed_count"`
}

// InspectOrFixSitePermissions scans site.RootDir (skipping symlinks) to preview or reset 0750/0640 & ownership (§9.3.1).
func InspectOrFixSitePermissions(plat system.Platform, site store.Site, activeEngine string, applyFix bool) (*PermissionReport, error) {
	rep := &PermissionReport{
		RootDir:  site.RootDir,
		SiteUser: site.SiteUser,
	}
	if site.RootDir == "" {
		return rep, nil
	}
	if _, err := os.Stat(site.RootDir); err != nil {
		return rep, err
	}

	targetUID, targetGID := -1, -1
	if site.SiteUser != "" {
		if u, err := osuser.Lookup(site.SiteUser); err == nil {
			targetUID, _ = strconv.Atoi(u.Uid)
			targetGID, _ = strconv.Atoi(u.Gid)
		}
	}
	webGID := targetGID
	for _, gName := range []string{activeEngine, "nginx", "www-data", "caddy"} {
		if gName == "" {
			continue
		}
		if g, err := osuser.LookupGroup(gName); err == nil {
			webGID, _ = strconv.Atoi(g.Gid)
			break
		}
	}

	err := filepath.Walk(site.RootDir, func(cur string, info os.FileInfo, walkErr error) error {
		if walkErr != nil {
			return nil
		}
		// Never follow or chown symlinks inside website directories
		linfo, err := os.Lstat(cur)
		if err != nil || linfo.Mode()&os.ModeSymlink != 0 {
			return nil
		}
		rep.TotalScanned++

		if linfo.IsDir() {
			base := linfo.Name()
			if base == ".git" || base == "node_modules" {
				return filepath.SkipDir
			}
		}

		desiredPerm := os.FileMode(0o640)
		slashCur := filepath.ToSlash(cur)
		baseName := linfo.Name()
		if linfo.IsDir() {
			desiredPerm = 0o750
		} else if strings.Contains(slashCur, "/.venv/bin/") || strings.Contains(slashCur, "/bin/") || baseName == "mvnw" || baseName == "gradlew" {
			desiredPerm = 0o750
		}
		curPerm := linfo.Mode().Perm()
		modeDiff := curPerm != desiredPerm

		ownerDiff := false
		if st, ok := linfo.Sys().(*syscall.Stat_t); ok && st != nil {
			if st.Uid == 0 && site.SiteUser != "" && os.Geteuid() == 0 {
				rep.RootOwnedFiles++
			}
			if os.Geteuid() == 0 && targetUID >= 0 {
				if int(st.Uid) != targetUID || (webGID >= 0 && int(st.Gid) != webGID) {
					ownerDiff = true
				}
			}
		}

		if modeDiff {
			rep.MismatchedMode++
		}
		if ownerDiff {
			rep.MismatchedOwner++
		}

		if applyFix && (modeDiff || ownerDiff) {
			fixed := false
			if modeDiff {
				if os.Chmod(cur, desiredPerm) == nil {
					fixed = true
				}
			}
			if ownerDiff && os.Geteuid() == 0 && targetUID >= 0 {
				if os.Lchown(cur, targetUID, webGID) == nil {
					fixed = true
				}
			}
			if fixed {
				rep.FixedCount++
			}
		}
		return nil
	})
	if err != nil {
		return rep, err
	}

	// Apply SELinux labels on root_dir and declared writable_dirs (§9.3 & §9.3.1)
	if applyFix && os.Geteuid() == 0 && plat != nil && plat.MAC().Enforcing() {
		_ = plat.MAC().SetFileContext(site.RootDir, "httpd_sys_content_t", true)
		for _, rel := range site.WritableDirs {
			rel = strings.TrimSpace(rel)
			if rel == "" {
				continue
			}
			wPath := filepath.Join(site.RootDir, filepath.Clean("/"+rel))
			if strings.HasPrefix(wPath, site.RootDir+string(os.PathSeparator)) {
				_ = os.MkdirAll(wPath, 0o750)
				if targetUID >= 0 {
					_ = os.Lchown(wPath, targetUID, webGID)
				}
				_ = plat.MAC().SetFileContext(wPath, "httpd_sys_rw_content_t", true)
			}
		}
	}

	return rep, nil
}
