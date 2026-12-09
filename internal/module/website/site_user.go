//go:build unix

package website

import (
	"context"
	"errors"
	"fmt"
	"os"
	osuser "os/user"
	"path/filepath"
	"regexp"
	"strconv"
	"strings"
	"time"

	"github.com/NotPeppa/ZeroPanel/internal/security"
	"github.com/NotPeppa/ZeroPanel/internal/store"
	"github.com/NotPeppa/ZeroPanel/internal/system"
	sysExec "github.com/NotPeppa/ZeroPanel/internal/system/exec"
	"golang.org/x/sys/unix"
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
		// Avoid silent UID sharing when two distinct domains normalize to the same zp_<slug> (e.g. a-b.com vs a.b.com).
		if st != nil && strings.TrimSpace(primaryDomain) != "" {
			if sites, err := st.ListSites(ctx); err == nil {
				normTarget := strings.ToLower(strings.TrimSpace(primaryDomain))
				collides := false
				for _, s := range sites {
					if s.SiteUser != username {
						continue
					}
					sameDomain := false
					for _, d := range s.Domains {
						if strings.ToLower(strings.TrimSpace(d)) == normTarget {
							sameDomain = true
							break
						}
					}
					if !sameDomain {
						collides = true
						break
					}
				}
				if collides {
					h := security.SHA256Hex(normTarget)[:4]
					base := strings.TrimPrefix(username, "zp_")
					if len(base) > 19 {
						base = strings.TrimRight(base[:19], "_")
					}
					username = "zp_" + base + "_" + h
				}
			}
		}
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
	return inspectOrFixSitePermissions(plat, site, activeEngine, applyFix, nil)
}

func inspectOrFixSitePermissions(plat system.Platform, site store.Site, activeEngine string, applyFix bool, original map[string]security.SafeStat) (*PermissionReport, error) {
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

	targetUID, webGID := sitePermissionOwners(site, activeEngine)

	err := security.WalkNoFollow(site.RootDir, func(dirFD int, name, relPath string, st security.SafeStat) error {
		if st.IsSymlink() {
			return nil
		}
		if !st.IsRegular() && !st.IsDir() {
			return nil
		}
		// Skip suspicious hardlinked files owned by another user (defense against fs.protected_hardlinks=0).
		if st.IsRegular() && st.Nlink > 1 && os.Geteuid() == 0 && targetUID >= 0 && int(st.Uid) != targetUID {
			return nil
		}
		rep.TotalScanned++

		baseName := name
		if name == "." {
			baseName = filepath.Base(site.RootDir)
		}
		if st.IsDir() && relPath != "." {
			if baseName == ".git" || baseName == "node_modules" {
				return filepath.SkipDir
			}
		}

		desiredPerm := os.FileMode(0o640)
		slashRel := "/" + strings.TrimPrefix(filepath.ToSlash(relPath), "./")
		if st.IsDir() {
			desiredPerm = 0o750
		} else if strings.Contains(slashRel, "/.venv/bin/") || strings.Contains(slashRel, "/bin/") || baseName == "mvnw" || baseName == "gradlew" {
			desiredPerm = 0o750
		}
		curPerm := st.Perm()
		modeDiff := curPerm != desiredPerm

		ownerDiff := false
		if st.Uid == 0 && site.SiteUser != "" && os.Geteuid() == 0 {
			rep.RootOwnedFiles++
		}
		if os.Geteuid() == 0 && targetUID >= 0 {
			if int(st.Uid) != targetUID || (webGID >= 0 && int(st.Gid) != webGID) {
				ownerDiff = true
			}
		}

		if modeDiff {
			rep.MismatchedMode++
		}
		if ownerDiff {
			rep.MismatchedOwner++
		}

		if applyFix && (modeDiff || ownerDiff) {
			file, err := security.OpenVerifiedEntry(dirFD, name, st)
			if err != nil {
				return err
			}
			defer file.Close()
			if original != nil {
				original[relPath] = st
			}
			if ownerDiff {
				if err := file.Chown(targetUID, webGID); err != nil {
					return err
				}
			}
			if err := unix.Fchmod(int(file.Fd()), uint32(desiredPerm)); err != nil {
				return err
			}
			rep.FixedCount++
		}
		return nil
	})
	if err != nil {
		return rep, err
	}

	if applyFix && original == nil {
		labelSitePermissions(plat, site, targetUID, webGID)
	}
	return rep, nil
}

func sitePermissionOwners(site store.Site, activeEngine string) (int, int) {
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

	return targetUID, webGID
}

func labelSitePermissions(plat system.Platform, site store.Site, targetUID, webGID int) {
	// Apply SELinux labels on root_dir and declared writable_dirs (§9.3 & §9.3.1)
	if os.Geteuid() == 0 && plat != nil && plat.MAC().Enforcing() {
		_ = plat.MAC().SetFileContext(site.RootDir, "httpd_sys_content_t", true)
		for _, rel := range site.WritableDirs {
			rel = strings.TrimSpace(rel)
			if rel == "" {
				continue
			}
			cleanRel := strings.TrimPrefix(filepath.Clean("/"+rel), "/")
			wPath := filepath.Join(site.RootDir, cleanRel)
			if cleanRel != "" && strings.HasPrefix(wPath, site.RootDir+string(os.PathSeparator)) {
				if security.MkdirAllUnderNoFollow(site.RootDir, cleanRel, 0o750, targetUID, webGID) == nil {
					_ = plat.MAC().SetFileContext(wPath, "httpd_sys_rw_content_t", true)
				}
			}
		}
	}

}

func restoreSitePermissions(root string, original map[string]security.SafeStat) error {
	if len(original) == 0 {
		return nil
	}
	var restoreErr error
	walkErr := security.WalkNoFollow(root, func(dirFD int, name, relPath string, current security.SafeStat) error {
		old, changed := original[relPath]
		if !changed {
			return nil
		}
		if current.Dev != old.Dev || current.Ino != old.Ino {
			return nil
		}
		file, err := security.OpenVerifiedEntry(dirFD, name, old)
		if err == nil {
			if current.Uid != old.Uid || current.Gid != old.Gid {
				err = file.Chown(int(old.Uid), int(old.Gid))
			}
			err = errors.Join(err, unix.Fchmod(int(file.Fd()), uint32(old.Perm())))
			_ = file.Close()
		}
		delete(original, relPath)
		if err != nil {
			restoreErr = errors.Join(restoreErr, fmt.Errorf("%s: %w", relPath, err))
		}
		return nil
	})
	if len(original) > 0 {
		restoreErr = errors.Join(restoreErr, fmt.Errorf("%d 个站点路径已移动或替换", len(original)))
	}
	return errors.Join(walkErr, restoreErr)
}
