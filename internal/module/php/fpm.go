package php

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"io"
	"os"
	osuser "os/user"
	"path/filepath"
	"regexp"
	"sort"
	"strconv"
	"strings"
	"sync"
	"syscall"

	"github.com/NotPeppa/ZeroPanel/internal/config"
	"github.com/NotPeppa/ZeroPanel/internal/store"
	"github.com/NotPeppa/ZeroPanel/internal/system"
)

var fpmMu sync.Mutex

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

	sockPath := fpmSocketPath(runDir, site.ID)

	safeSiteName := strings.NewReplacer("\r", " ", "\n", " ").Replace(site.Name)
	var b bytes.Buffer
	fmt.Fprintf(&b, "; Managed by ZeroPanel - Site #%d (%s)\n", site.ID, safeSiteName)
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
		if strings.ContainsAny(site.RootDir, "\r\n") {
			return "", fmt.Errorf("站点根目录包含非法换行字符")
		}
		fmt.Fprintf(&b, "php_admin_value[open_basedir] = %s:/tmp\n", site.RootDir)
	}
	return b.String(), nil
}

func fpmSocketPath(runDir string, siteID int64) string {
	return filepath.Join(runDir, "php", fmt.Sprintf("site-%d.sock", siteID))
}

func fpmSocketGroup(path string) (int, bool, error) {
	info, err := os.Lstat(path)
	if os.IsNotExist(err) {
		return 0, false, nil
	}
	if err != nil {
		return 0, false, err
	}
	stat, ok := info.Sys().(*syscall.Stat_t)
	if !ok || info.Mode()&os.ModeSocket == 0 {
		return 0, false, fmt.Errorf("PHP-FPM 路径不是套接字 %s", path)
	}
	return int(stat.Gid), true, nil
}

// FPM inherits listening sockets across reloads, retaining their old group.
func syncFPMSocketGroup(runDir string, site store.Site, webGroup string) error {
	path := fpmSocketPath(runDir, site.ID)
	current, exists, err := fpmSocketGroup(path)
	if err != nil || !exists {
		return err // Newly started pools create their sockets with the configured group.
	}
	if webGroup == "" {
		webGroup = site.SiteUser
	}
	group, err := osuser.LookupGroup(webGroup)
	if err != nil {
		return err
	}
	gid, err := strconv.Atoi(group.Gid)
	if err != nil || current == gid {
		return err
	}
	return os.Lchown(path, -1, gid)
}

type fpmPoolFile struct {
	content []byte
	info    os.FileInfo
}

func readFPMPool(path string) (fpmPoolFile, error) {
	file, err := os.Open(path)
	if err != nil {
		return fpmPoolFile{}, err
	}
	defer file.Close()
	info, err := file.Stat()
	if err != nil {
		return fpmPoolFile{}, err
	}
	content, err := io.ReadAll(file)
	return fpmPoolFile{content: content, info: info}, err
}

func writeFPMPool(path string, pool fpmPoolFile) error {
	file, err := os.CreateTemp(filepath.Dir(path), ".zp-fpm-")
	if err != nil {
		return err
	}
	defer os.Remove(file.Name())
	defer file.Close()
	if _, err := file.Write(pool.content); err != nil {
		return err
	}
	mode := os.FileMode(0o644)
	if pool.info != nil {
		mode = pool.info.Mode()
		if stat, ok := pool.info.Sys().(*syscall.Stat_t); ok && os.Geteuid() == 0 {
			if err := file.Chown(int(stat.Uid), int(stat.Gid)); err != nil {
				return err
			}
		}
	}
	if err := file.Chmod(mode); err != nil {
		return err
	}
	if err := file.Close(); err != nil {
		return err
	}
	return os.Rename(file.Name(), path)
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
	fpmMu.Lock()
	defer fpmMu.Unlock()
	activeEngine, err := st.GetActiveWebServer(ctx)
	if err != nil {
		return err
	}
	return reconcileFPMPools(ctx, plat, cfg, st, activeEngine, nil)
}

// WithFPMPoolsForEngine prepares FPM for handover and restores its state if apply fails.
func WithFPMPoolsForEngine(ctx context.Context, plat system.Platform, cfg *config.Config, st *store.Store, engine string, apply func() error) error {
	fpmMu.Lock()
	defer fpmMu.Unlock()
	return reconcileFPMPools(ctx, plat, cfg, st, engine, apply)
}

func reconcileFPMPools(ctx context.Context, plat system.Platform, cfg *config.Config, st *store.Store, engine string, apply func() error) error {
	var undo []func() error
	err := syncFPMPoolsForEngine(ctx, plat, cfg, st, engine, &undo)
	if err == nil && apply != nil {
		err = apply()
	}
	if err != nil {
		for i := len(undo) - 1; i >= 0; i-- {
			if undoErr := undo[i](); undoErr != nil {
				err = errors.Join(err, fmt.Errorf("恢复 PHP-FPM: %w", undoErr))
			}
		}
	}
	return err
}

func syncFPMPoolsForEngine(ctx context.Context, plat system.Platform, cfg *config.Config, st *store.Store, engine string, undo *[]func() error) error {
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
	webGroup := detectWebServerGroup(engine)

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

		previousFiles := make(map[string]fpmPoolFile)
		previousGroups := make(map[string]int)
		touchedService, wasRunning := false, false
		*undo = append(*undo, func() error {
			var rollbackErr error
			for path, file := range previousFiles {
				if file.info == nil {
					if err := os.Remove(path); err != nil && !os.IsNotExist(err) {
						rollbackErr = errors.Join(rollbackErr, err)
					}
				} else {
					rollbackErr = errors.Join(rollbackErr, writeFPMPool(path, file))
				}
			}
			if touchedService {
				if wasRunning {
					rollbackErr = errors.Join(rollbackErr, plat.Service().Reload(layout.FPMService))
				} else {
					rollbackErr = errors.Join(rollbackErr, plat.Service().Stop(layout.FPMService))
				}
			}
			for path, gid := range previousGroups {
				if current, ok, err := fpmSocketGroup(path); err != nil {
					rollbackErr = errors.Join(rollbackErr, err)
				} else if ok && current != gid {
					rollbackErr = errors.Join(rollbackErr, os.Lchown(path, -1, gid))
				}
			}
			return rollbackErr
		})
		if os.Geteuid() == 0 {
			for _, site := range sitesByVer[ver] {
				path := fpmSocketPath(cfg.Paths.RunDir, site.ID)
				gid, ok, err := fpmSocketGroup(path)
				if err != nil {
					return err
				}
				if ok {
					previousGroups[path] = gid
				}
			}
		}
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
					path := filepath.Join(layout.PoolDir, name)
					previous, err := readFPMPool(path)
					if err != nil {
						return err
					}
					if err := os.Remove(path); err != nil {
						return err
					}
					previousFiles[path] = previous
				}
			}
		}

		// Write or update desired pool configs
		for name, content := range desiredFiles {
			fullPath := filepath.Join(layout.PoolDir, name)
			existing, err := readFPMPool(fullPath)
			if err == nil && bytes.Equal(existing.content, content) {
				continue
			}
			if err != nil && !os.IsNotExist(err) {
				return err
			}
			if err := writeFPMPool(fullPath, fpmPoolFile{content: content}); err != nil {
				return err
			}
			previousFiles[fullPath] = existing
		}

		if len(previousFiles) != 0 && os.Geteuid() == 0 {
			svcSt, err := plat.Service().Status(layout.FPMService)
			if err != nil {
				return err
			}
			wasRunning = svcSt.Running
			var serviceErr error
			if wasRunning {
				touchedService = true
				serviceErr = plat.Service().Reload(layout.FPMService)
			} else if len(desiredFiles) > 0 {
				touchedService = true
				serviceErr = plat.Service().Start(layout.FPMService)
			}
			if serviceErr != nil {
				return fmt.Errorf("同步 PHP-FPM 服务 %s: %w", layout.FPMService, serviceErr)
			}
		}
		if os.Geteuid() == 0 {
			for _, site := range sitesByVer[ver] {
				if err := syncFPMSocketGroup(cfg.Paths.RunDir, site, webGroup); err != nil {
					return fmt.Errorf("同步 PHP-FPM 站点 %q 的套接字权限: %w", site.Name, err)
				}
			}
		}
	}
	return nil
}
