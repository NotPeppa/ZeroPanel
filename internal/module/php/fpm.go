package php

import (
	"bytes"
	"context"
	"fmt"
	"os"
	osuser "os/user"
	"path/filepath"
	"regexp"
	"sort"
	"strings"

	"github.com/NotPeppa/ZeroPanel/internal/config"
	"github.com/NotPeppa/ZeroPanel/internal/store"
	"github.com/NotPeppa/ZeroPanel/internal/system"
)

var allowedINIKeyRe = regexp.MustCompile(`^[a-zA-Z0-9_.]{2,64}$`)

// DefaultINIOverrides provides sensible lightweight defaults when customizing php.ini.
func DefaultINIOverrides() map[string]string {
	return map[string]string{
		"memory_limit":        "256M",
		"upload_max_filesize": "64M",
		"post_max_size":       "64M",
		"max_execution_time":  "120",
		"date.timezone":       "Asia/Shanghai",
	}
}

// RenderINIDropIn renders 99-zeropanel.ini from validated key-value overrides.
func RenderINIDropIn(overrides map[string]string) (string, error) {
	var keys []string
	for k, v := range overrides {
		k = strings.TrimSpace(k)
		if k == "" {
			continue
		}
		if !allowedINIKeyRe.MatchString(k) {
			return "", fmt.Errorf("非法的 php.ini 配置键 %q", k)
		}
		if strings.ContainsAny(v, "\r\n") {
			return "", fmt.Errorf("配置项 %q 包含非法换行符", k)
		}
		keys = append(keys, k)
	}
	sort.Strings(keys)

	var b bytes.Buffer
	b.WriteString("; Managed by ZeroPanel - do not edit manually\n[PHP]\n")
	for _, k := range keys {
		val := strings.TrimSpace(overrides[k])
		fmt.Fprintf(&b, "%s = %s\n", k, val)
	}
	return b.String(), nil
}

// RenderFPMPool renders a per-site PHP-FPM pool config with `pm = ondemand` and isolated system user (§9.3).
func RenderFPMPool(site store.Site, runDir, webServerGroup string) (string, error) {
	if site.SiteUser == "" {
		return "", fmt.Errorf("PHP 网站 #%d 未指定运行用户", site.ID)
	}
	if runDir == "" {
		runDir = "/run/zeropanel"
	}
	if webServerGroup == "" {
		webServerGroup = site.SiteUser
	}
	maxChildren := site.FPMMaxChildren
	if maxChildren < 1 {
		maxChildren = 10
	}
	if maxChildren > 500 {
		maxChildren = 500
	}

	sockPath := filepath.Join(runDir, "php", fmt.Sprintf("site-%d.sock", site.ID))

	var b bytes.Buffer
	fmt.Fprintf(&b, "; Managed by ZeroPanel - Site #%d (%s)\n", site.ID, site.Name)
	fmt.Fprintf(&b, "[zp_site_%d]\n", site.ID)
	fmt.Fprintf(&b, "user = %s\n", site.SiteUser)
	fmt.Fprintf(&b, "group = %s\n", site.SiteUser)
	fmt.Fprintf(&b, "listen = %s\n", sockPath)
	fmt.Fprintf(&b, "listen.owner = %s\n", site.SiteUser)
	fmt.Fprintf(&b, "listen.group = %s\n", webServerGroup)
	fmt.Fprintf(&b, "listen.mode = 0660\n\n")
	fmt.Fprintf(&b, "pm = ondemand\n")
	fmt.Fprintf(&b, "pm.max_children = %d\n", maxChildren)
	fmt.Fprintf(&b, "pm.process_idle_timeout = 10s\n")
	fmt.Fprintf(&b, "pm.max_requests = 500\n\n")
	if site.RootDir != "" {
		fmt.Fprintf(&b, "php_admin_value[open_basedir] = %s:/tmp\n", site.RootDir)
	}
	return b.String(), nil
}

func detectWebServerGroup(activeEngine string) string {
	candidates := []string{"nginx", "www-data", "http"}
	if activeEngine == "caddy" {
		candidates = []string{"caddy", "www-data", "nginx"}
	}
	for _, g := range candidates {
		if _, err := osuser.LookupGroup(g); err == nil {
			return g
		}
	}
	return ""
}

// SyncAllFPMPools reconciles zp-site-<id>.conf across all PHP versions and reloads affected FPM services (§9.3).
func SyncAllFPMPools(ctx context.Context, plat system.Platform, cfg *config.Config, st *store.Store) error {
	sockDir := filepath.Join(cfg.Paths.RunDir, "php")
	if err := os.MkdirAll(sockDir, 0o755); err != nil {
		return err
	}
	if os.Geteuid() == 0 && plat.MAC().Enforcing() {
		_ = plat.MAC().SetFileContext(sockDir, "httpd_var_run_t", true)
	}

	sites, err := st.ListSites(ctx)
	if err != nil {
		return err
	}
	activeEngine, _ := st.GetActiveWebServer(ctx)
	webGroup := detectWebServerGroup(activeEngine)

	// Group enabled PHP sites by their target PHP version
	sitesByVer := make(map[string][]store.Site)
	for _, s := range sites {
		if s.Enabled && s.SiteType == "php" && s.PHPVersion != "" {
			sitesByVer[s.PHPVersion] = append(sitesByVer[s.PHPVersion], s)
		}
	}

	runtimes, _ := st.ListPHPRuntimes(ctx)
	versionSet := make(map[string]bool)
	for _, v := range SupportedSeries {
		versionSet[v] = true
	}
	for _, rt := range runtimes {
		versionSet[rt.Version] = true
	}

	info := plat.Info()
	for ver := range versionSet {
		layout := ResolveLayout(info, ver, cfg.Paths.DataDir, "all", nil)
		desiredFiles := make(map[string][]byte)
		for _, site := range sitesByVer[ver] {
			confStr, err := RenderFPMPool(site, cfg.Paths.RunDir, webGroup)
			if err != nil {
				return err
			}
			fileName := fmt.Sprintf("zp-site-%d.conf", site.ID)
			desiredFiles[fileName] = []byte(confStr)
		}

		changed := false
		if len(desiredFiles) > 0 {
			if err := os.MkdirAll(layout.PoolDir, 0o755); err != nil {
				return err
			}
		}

		// Clean stale zp-site-*.conf files that moved to another PHP version or were deleted
		if entries, err := os.ReadDir(layout.PoolDir); err == nil {
			for _, de := range entries {
				name := de.Name()
				if !strings.HasPrefix(name, "zp-site-") || !strings.HasSuffix(name, ".conf") {
					continue
				}
				if _, keep := desiredFiles[name]; !keep {
					_ = os.Remove(filepath.Join(layout.PoolDir, name))
					changed = true
				}
			}
		}

		// Write or update desired pool configs
		for name, content := range desiredFiles {
			fullPath := filepath.Join(layout.PoolDir, name)
			existing, err := os.ReadFile(fullPath)
			if err == nil && bytes.Equal(existing, content) {
				continue
			}
			tmp := fullPath + ".tmp"
			if err := os.WriteFile(tmp, content, 0o644); err != nil {
				return err
			}
			if err := os.Rename(tmp, fullPath); err != nil {
				_ = os.Remove(tmp)
				return err
			}
			changed = true
		}

		if changed && os.Geteuid() == 0 {
			svcSt, _ := plat.Service().Status(layout.FPMService)
			if svcSt.Running {
				_ = plat.Service().Reload(layout.FPMService)
			} else if len(desiredFiles) > 0 {
				_ = plat.Service().Start(layout.FPMService)
			}
		}
	}
	return nil
}
