//go:build unix

package lifecycle

import (
	"context"
	"fmt"
	"io"
	"os"
	osexec "os/exec"
	"path/filepath"
	"strings"
	"syscall"
	"time"

	"github.com/NotPeppa/ZeroPanel/internal/config"
	"github.com/NotPeppa/ZeroPanel/internal/module/php"
	"github.com/NotPeppa/ZeroPanel/internal/store"
	"github.com/NotPeppa/ZeroPanel/internal/system"
	sysCron "github.com/NotPeppa/ZeroPanel/internal/system/cron"
)

const GatewaySystemUser = "zeropanel"

type CronCleanMode string

const (
	CronCommentOut CronCleanMode = "comment" // Preserve schedule/commands commented out (§10.7)
	CronDelete     CronCleanMode = "delete"  // Delete ZeroPanel cron entries completely (§10.7)
)

type UninstallOptions struct {
	ConfigPath        string
	Purge             bool          // Also remove /var/lib/zeropanel, logs, config, and zeropanel user (§10.7)
	CronMode          CronCleanMode // "comment" (default) | "delete"
	BinaryPath        string        // Optional explicit binary path to remove
	RemoveSites       bool          // Optional: stop site app services, remove vhosts & managed RootDir, delete zp_* site users
	RemoveWebRuntimes bool          // Optional: stop & uninstall Nginx, Caddy, PHP-FPM versions, and managed Java/Python runtimes
	RemoveApps        bool          // Optional: stop & uninstall Recipe apps/databases (MariaDB/MySQL/PostgreSQL/Redis/etc.)
	PurgeAppData      bool          // Optional: when RemoveApps is true, also remove underlying app/DB DataDir (e.g. /var/lib/mysql)
}

// UninstallPanel removes ZeroPanel. By default, deployed websites, Web servers, PHP-FPM, and databases remain untouched (§10.7);
// administrators may explicitly opt into stopping and removing managed workloads via UninstallOptions.
func UninstallPanel(ctx context.Context, plat system.Platform, opts UninstallOptions) error {
	cfgPath := config.ResolvePath(opts.ConfigPath)
	cfg, _ := config.Load(cfgPath)

	cronMode := opts.CronMode
	if cronMode != CronDelete {
		cronMode = CronCommentOut
	}

	// 1. Handle cron jobs that depend on `zp cron-run` / `zp cert-renew` (§10.7)
	cleanPanelCron(plat, cfg, cronMode)

	// 2. Stop & disable the zeropanel service
	if plat != nil && plat.Service().Name() != "none" {
		_ = plat.Service().Uninstall(ServiceName)
	}

	// 3. Remove panel port firewall rule
	if cfg != nil && os.Geteuid() == 0 && plat != nil {
		_ = plat.Firewall().RemovePort(cfg.Server.Port, "tcp")
	}

	// 4. Optional: Tear down user-selected managed workloads BEFORE purging panel.db
	if opts.RemoveSites || opts.RemoveWebRuntimes || opts.RemoveApps {
		cleanManagedWorkloads(ctx, plat, cfg, cfgPath, opts)
	}

	// 5. Purge panel data/logs/config & `zeropanel` system user ONLY if --purge is requested (§10.7)
	if opts.Purge && cfg != nil {
		_ = os.RemoveAll(cfg.Paths.DataDir)
		_ = os.RemoveAll(cfg.Paths.LogDir)
		_ = os.RemoveAll(cfg.Paths.RunDir)
		_ = os.Remove(cfgPath)
		if filepath.Base(filepath.Dir(cfgPath)) == "zeropanel" {
			_ = os.RemoveAll(filepath.Dir(cfgPath))
		}
		if os.Geteuid() == 0 && plat != nil {
			delSystemUser(ctx, plat, GatewaySystemUser)
		}
	}

	// 6. Remove panel binary, rollback backup (.prev), and /usr/bin/zp symlink
	removePanelBinaries(opts.BinaryPath, os.Geteuid() == 0)
	return nil
}

// BuildUninstallCLIArgs serializes UninstallOptions into `zp uninstall -y ...` CLI flags for detached execution.
func BuildUninstallCLIArgs(opts UninstallOptions) []string {
	args := []string{"uninstall", "-y"}
	if strings.TrimSpace(opts.ConfigPath) != "" {
		args = append(args, "--config", strings.TrimSpace(opts.ConfigPath))
	}
	if opts.Purge {
		args = append(args, "--purge")
	}
	if opts.CronMode == CronDelete {
		args = append(args, "--cron", "delete")
	} else {
		args = append(args, "--cron", "comment")
	}
	if opts.RemoveSites {
		args = append(args, "--remove-sites")
	}
	if opts.RemoveWebRuntimes {
		args = append(args, "--remove-runtimes")
	}
	if opts.RemoveApps {
		args = append(args, "--remove-apps")
	}
	if opts.PurgeAppData {
		args = append(args, "--purge-app-data")
	}
	return args
}

// SpawnDetachedUninstall launches `zp uninstall -y ...` outside `zeropanel.service`'s cgroup/session
// so stopping `zeropanel` from the Web UI never kills the in-flight uninstaller before binary/data removal finishes.
func SpawnDetachedUninstall(plat system.Platform, opts UninstallOptions) error {
	exe := strings.TrimSpace(opts.BinaryPath)
	if exe == "" {
		if selfExe, err := os.Executable(); err == nil && selfExe != "" {
			exe = selfExe
		} else {
			exe = "/usr/local/bin/zp"
		}
	}
	cliArgs := BuildUninstallCLIArgs(opts)
	shellSnippet := `sleep 1; exec "$0" "$@"`

	if os.Geteuid() == 0 && plat != nil && plat.Service().Name() == "systemd" {
		if systemdRun, lookErr := osexec.LookPath("systemd-run"); lookErr == nil {
			runArgs := append([]string{"--unit=zeropanel-uninstall", "--collect", "/bin/sh", "-c", shellSnippet, exe}, cliArgs...)
			cmd := osexec.Command(systemdRun, runArgs...)
			if err := cmd.Start(); err == nil {
				_ = cmd.Process.Release()
				return nil
			}
		}
	}

	shArgs := append([]string{"-c", shellSnippet, exe}, cliArgs...)
	cmd := osexec.Command("/bin/sh", shArgs...)
	cmd.SysProcAttr = &syscall.SysProcAttr{Setsid: true}
	if devNull, err := os.OpenFile(os.DevNull, os.O_RDWR, 0); err == nil {
		cmd.Stdin = devNull
		cmd.Stdout = devNull
		cmd.Stderr = devNull
		defer devNull.Close()
	}
	if err := cmd.Start(); err != nil {
		return err
	}
	_ = cmd.Process.Release()
	return nil
}

func isManagedInstallBinPath(p string) bool {
	clean := filepath.Clean(strings.TrimSpace(p))
	for _, prefix := range []string{"/usr/local/bin/", "/usr/bin/", "/usr/sbin/", "/opt/zeropanel/"} {
		if strings.HasPrefix(clean, prefix) && filepath.Base(clean) == "zp" {
			return true
		}
	}
	return false
}

func removePanelBinaries(explicitBin string, includeSystemPaths bool) {
	candidates := make(map[string]struct{})
	addCandidate := func(p string) {
		p = strings.TrimSpace(p)
		if p == "" {
			return
		}
		clean := filepath.Clean(p)
		candidates[clean] = struct{}{}
		candidates[clean+".prev"] = struct{}{}
	}

	if strings.TrimSpace(explicitBin) != "" {
		raw := filepath.Clean(strings.TrimSpace(explicitBin))
		if resolved, err := filepath.EvalSymlinks(raw); err == nil && resolved != "" && resolved != raw {
			if isManagedInstallBinPath(resolved) || filepath.Base(resolved) == "zp" {
				addCandidate(resolved)
			}
		}
		addCandidate(raw)
	}

	if includeSystemPaths {
		if exe, err := os.Executable(); err == nil && exe != "" {
			if isManagedInstallBinPath(exe) {
				addCandidate(exe)
			}
			if resolved, rErr := filepath.EvalSymlinks(exe); rErr == nil && isManagedInstallBinPath(resolved) {
				addCandidate(resolved)
			}
		}
		// Standard install location (`scripts/install.sh`)
		addCandidate("/usr/local/bin/zp")

		// Clean convenience symlinks (/usr/bin/zp, /usr/sbin/zp) if they point to a `zp` binary
		for _, sym := range []string{"/usr/bin/zp", "/usr/sbin/zp"} {
			if fi, err := os.Lstat(sym); err == nil && fi.Mode()&os.ModeSymlink != 0 {
				if target, tErr := os.Readlink(sym); tErr == nil && filepath.Base(target) == "zp" {
					candidates[sym] = struct{}{}
				}
			}
		}
	}

	for p := range candidates {
		_ = os.Remove(p)
	}
}

func delSystemUser(ctx context.Context, plat system.Platform, username string) {
	if strings.TrimSpace(username) == "" || plat == nil {
		return
	}
	cctx, cancel := context.WithTimeout(ctx, 10*time.Second)
	defer cancel()
	if plat.Info().Family == "alpine" {
		_ = osexec.CommandContext(cctx, "deluser", username).Run()
	} else {
		_ = osexec.CommandContext(cctx, "userdel", username).Run()
	}
}

func cleanManagedWorkloads(ctx context.Context, plat system.Platform, cfg *config.Config, cfgPath string, opts UninstallOptions) {
	var (
		sites        []store.Site
		siteUsers    []store.SiteUserRecord
		phpRuntimes  []store.PHPRuntime
		langRuntimes []store.LanguageRuntime
		apps         []store.AppRecord
	)

	if cfg != nil && cfg.DBPath() != "" && fileExists(cfg.DBPath()) {
		if st, err := store.Open(cfg.DBPath()); err == nil {
			sites, _ = st.ListSites(ctx)
			siteUsers, _ = st.ListSiteUsers(ctx)
			phpRuntimes, _ = st.ListPHPRuntimes(ctx)
			langRuntimes, _ = st.ListLanguageRuntimes(ctx, "")
			apps, _ = st.ListApps(ctx)

			if !opts.Purge {
				if opts.RemoveSites {
					for _, s := range sites {
						_ = st.DeleteSite(ctx, s.ID)
					}
					for _, u := range siteUsers {
						if u.ManagedByPanel {
							_ = st.DeleteSiteUser(ctx, u.Username)
						}
					}
				}
				if opts.RemoveWebRuntimes {
					_ = st.SetActiveWebServer(ctx, "")
					for _, rt := range phpRuntimes {
						if rt.Installed {
							cp := rt
							cp.Installed = false
							_ = st.UpsertPHPRuntime(ctx, &cp)
						}
					}
					for _, lrt := range langRuntimes {
						if lrt.Source != "custom" {
							_ = st.DeleteLanguageRuntime(ctx, lrt.ID)
						}
					}
				}
				if opts.RemoveApps {
					for _, a := range apps {
						_ = st.DeleteApp(ctx, a.ID)
					}
					if opts.PurgeAppData {
						if dbs, err := st.ListDatabases(ctx, ""); err == nil {
							for _, d := range dbs {
								_ = st.DeleteDatabase(ctx, d.ID)
							}
						}
						if dbUsers, err := st.ListDatabaseUsers(ctx, ""); err == nil {
							for _, du := range dbUsers {
								_ = st.DeleteDatabaseUser(ctx, du.ID)
							}
						}
					}
				}
			}
			_ = st.Close()
		}
	}

	isRoot := os.Geteuid() == 0
	hasSvc := plat != nil && plat.Service().Name() != "none"
	dataDir := ""
	if cfg != nil {
		dataDir = cfg.Paths.DataDir
	}

	// A. Optional: Stop & remove managed websites, site app services, vhosts, RootDir, and isolated zp_* site users
	if opts.RemoveSites {
		nginxBase := "/etc/nginx/zeropanel"
		if !isRoot && dataDir != "" {
			nginxBase = filepath.Join(dataDir, "webserver", "nginx")
		}

		for _, site := range sites {
			unitName := fmt.Sprintf("zp-app-%d", site.ID)
			if hasSvc && (site.SiteType == "java" || site.SiteType == "python") {
				_ = plat.Service().Uninstall(unitName)
			}
			if isRoot {
				_ = os.Remove(filepath.Join("/etc/default", unitName))
				_ = os.Remove(filepath.Join("/var/log/zp-apps", fmt.Sprintf("site-%d.log", site.ID)))
			}
			if dataDir != "" {
				_ = os.Remove(filepath.Join(dataDir, "site-apps", unitName+".env"))
				_ = os.Remove(filepath.Join(dataDir, "site-apps", unitName+".service"))
			}
			if cfg != nil && cfg.Paths.LogDir != "" {
				_ = os.Remove(filepath.Join(cfg.Paths.LogDir, "sites", fmt.Sprintf("site-%d.log", site.ID)))
			}
			if nginxBase != "" {
				_ = os.Remove(filepath.Join(nginxBase, "sites", fmt.Sprintf("%d.conf", site.ID)))
			}
			if site.SiteType == "php" && site.PHPVersion != "" && plat != nil {
				layout := php.ResolveLayout(plat.Info(), site.PHPVersion, dataDir, "all", nil)
				if layout.PoolDir != "" {
					_ = os.Remove(filepath.Join(layout.PoolDir, fmt.Sprintf("zp_%d.conf", site.ID)))
				}
			}
			if IsSafeManagedDirToDelete(site.RootDir, cfg, cfgPath) {
				_ = os.RemoveAll(filepath.Clean(site.RootDir))
			}
		}

		for _, u := range siteUsers {
			if u.ManagedByPanel && strings.HasPrefix(u.Username, "zp_") && isRoot {
				delSystemUser(ctx, plat, u.Username)
			}
		}

		if isRoot && !opts.RemoveWebRuntimes && hasSvc {
			for _, eng := range []string{"nginx", "caddy"} {
				if st, err := plat.Service().Status(eng); err == nil && st.Running {
					_ = plat.Service().Reload(eng)
				}
			}
		}
	}

	// B. Optional: Stop & uninstall Nginx, Caddy, PHP-FPM runtimes, and managed Java/Python runtimes
	if opts.RemoveWebRuntimes {
		nginxMain := "/etc/nginx/nginx.conf"
		if !isRoot && dataDir != "" {
			nginxMain = filepath.Join(dataDir, "webserver", "nginx", "nginx.conf")
		}
		stripNginxManagedInclude(nginxMain)

		if isRoot && plat != nil {
			for _, eng := range []string{"nginx", "caddy"} {
				if hasSvc {
					_ = plat.Service().Stop(eng)
					_ = plat.Service().Disable(eng)
				}
				if ok, _, _ := plat.Pkg().IsInstalled(eng); ok {
					_ = plat.Pkg().Remove(ctx, []string{eng}, io.Discard)
				}
			}
			_ = os.RemoveAll("/etc/nginx/zeropanel")
			_ = os.Remove("/etc/caddy/zeropanel.json")
			_ = plat.Firewall().RemovePort(80, "tcp")
			_ = plat.Firewall().RemovePort(443, "tcp")
		} else if dataDir != "" {
			_ = os.RemoveAll(filepath.Join(dataDir, "webserver"))
		}

		// PHP-FPM runtimes
		if plat != nil {
			phpByVer := make(map[string]store.PHPRuntime, len(phpRuntimes))
			for _, rt := range phpRuntimes {
				phpByVer[rt.Version] = rt
			}
			for _, ver := range php.SupportedSeries {
				layout := php.ResolveLayout(plat.Info(), ver, dataDir, "all", nil)
				rt, inDB := phpByVer[ver]
				installed := inDB && rt.Installed
				if isRoot && len(layout.BasePackages) > 0 {
					if ok, _, _ := plat.Pkg().IsInstalled(layout.BasePackages[0]); ok {
						installed = true
					}
				}
				if !installed {
					continue
				}
				if isRoot {
					if hasSvc && layout.FPMService != "" {
						_ = plat.Service().Stop(layout.FPMService)
						_ = plat.Service().Disable(layout.FPMService)
					}
					var pkgs []string
					for _, ext := range rt.Extensions {
						if p := php.ExtensionPackage(plat.Info().Family, ver, ext); p != "" {
							pkgs = append(pkgs, p)
						}
					}
					pkgs = append(pkgs, layout.BasePackages...)
					if len(pkgs) > 0 {
						_ = plat.Pkg().Remove(ctx, pkgs, io.Discard)
					}
				}
				if layout.INIDropIn != "" {
					_ = os.Remove(layout.INIDropIn)
				}
				if layout.PoolDir != "" {
					if entries, err := os.ReadDir(layout.PoolDir); err == nil {
						for _, e := range entries {
							if strings.HasPrefix(e.Name(), "zp_") && strings.HasSuffix(e.Name(), ".conf") {
								_ = os.Remove(filepath.Join(layout.PoolDir, e.Name()))
							}
						}
					}
				}
			}
		}
		if !isRoot && dataDir != "" {
			_ = os.RemoveAll(filepath.Join(dataDir, "php"))
		}

		// Managed Java / Python runtimes (NEVER delete source == "custom" user directories!)
		managedRtBase := "/usr/local/lib/zp-runtimes"
		if !isRoot && dataDir != "" {
			managedRtBase = filepath.Join(dataDir, "runtimes")
		}
		cleanRtPrefix := filepath.Clean(managedRtBase) + string(os.PathSeparator)
		for _, rt := range langRuntimes {
			switch rt.Source {
			case "adoptium", "tarball":
				cleanHome := filepath.Clean(rt.HomeDir)
				if rt.HomeDir != "" && strings.HasPrefix(cleanHome, cleanRtPrefix) {
					_ = os.RemoveAll(cleanHome)
				}
			case "pkg":
				if isRoot && plat != nil && rt.PackageName != "" {
					_ = plat.Pkg().Remove(ctx, strings.Split(rt.PackageName, ","), io.Discard)
				}
			case "custom":
				// User-owned path; never delete from disk
			}
		}
		_ = os.RemoveAll(managedRtBase)
	}

	// C. Optional: Stop & uninstall Recipe apps & databases (MariaDB, MySQL, PostgreSQL, Redis, Memcached, etc.)
	if opts.RemoveApps {
		for _, app := range apps {
			if isRoot && hasSvc && app.ServiceName != "" {
				if app.InstallType == "binary" {
					_ = plat.Service().Uninstall(app.ServiceName)
				} else {
					_ = plat.Service().Stop(app.ServiceName)
					_ = plat.Service().Disable(app.ServiceName)
				}
			}
			if isRoot && plat != nil && app.InstallType == "pkg" && len(app.Packages) > 0 {
				_ = plat.Pkg().Remove(ctx, app.Packages, io.Discard)
			}
			if app.BinaryPath != "" {
				bp := filepath.Clean(app.BinaryPath)
				if strings.HasPrefix(bp, "/usr/local/bin/") || (dataDir != "" && strings.HasPrefix(bp, filepath.Clean(dataDir)+string(os.PathSeparator))) {
					_ = os.Remove(bp)
				}
			}
			if app.ConfigPath != "" {
				cp := filepath.Clean(app.ConfigPath)
				if strings.Contains(strings.ToLower(filepath.Base(cp)), "zeropanel") ||
					(dataDir != "" && strings.HasPrefix(cp, filepath.Clean(dataDir)+string(os.PathSeparator))) {
					_ = os.Remove(cp)
				}
			}
			if opts.PurgeAppData && IsSafeManagedDirToDelete(app.DataDir, cfg, cfgPath) {
				_ = os.RemoveAll(filepath.Clean(app.DataDir))
			}
		}
	}
}

// IsSafeManagedDirToDelete strictly guards against deleting system directories, shallow roots, symlinks,
// the panel's own DataDir ancestor, or the active working directory / workspace.
func IsSafeManagedDirToDelete(targetPath string, cfg *config.Config, cfgPath string) bool {
	raw := strings.TrimSpace(targetPath)
	if raw == "" {
		return false
	}
	p := filepath.Clean(raw)
	if !filepath.IsAbs(p) || p == "/" || p == "." {
		return false
	}

	fi, err := os.Lstat(p)
	if err != nil {
		return false
	}
	if fi.Mode()&os.ModeSymlink != 0 || !fi.IsDir() {
		return false
	}

	parts := strings.Split(strings.Trim(p, "/"), "/")
	if len(parts) < 3 {
		// Reject depth 1 (/var, /etc, /home, /Users, /opt, /srv, /tmp) and depth 2 (/var/www, /var/lib, /Users/<user>, /home/<user>)
		return false
	}

	// Reject core OS trees at any depth
	for _, sysPrefix := range []string{
		"/bin/", "/sbin/", "/lib/", "/lib64/",
		"/usr/bin/", "/usr/sbin/", "/usr/lib/", "/usr/libexec/",
		"/etc/", "/boot/", "/dev/", "/proc/", "/sys/", "/run/",
	} {
		if p+"/" == sysPrefix || strings.HasPrefix(p+"/", sysPrefix) {
			return false
		}
	}

	// Never delete current working directory or any ancestor of it (protects dev workspaces!)
	if cwd, err := os.Getwd(); err == nil && cwd != "" {
		cwdClean := filepath.Clean(cwd)
		if p == cwdClean || strings.HasPrefix(cwdClean, p+string(os.PathSeparator)) {
			return false
		}
	}

	// Never delete an ancestor of config file or panel DataDir
	if cfgPath != "" {
		if absCfg, err := filepath.Abs(cfgPath); err == nil {
			cfgClean := filepath.Clean(absCfg)
			if p == filepath.Dir(cfgClean) || strings.HasPrefix(cfgClean, p+string(os.PathSeparator)) {
				return false
			}
		}
	}
	if cfg != nil && cfg.Paths.DataDir != "" {
		if absData, err := filepath.Abs(cfg.Paths.DataDir); err == nil {
			dataClean := filepath.Clean(absData)
			if p == dataClean || strings.HasPrefix(dataClean, p+string(os.PathSeparator)) {
				return false
			}
		}
	}

	return true
}

func stripNginxManagedInclude(mainConfPath string) {
	if mainConfPath == "" || !fileExists(mainConfPath) {
		return
	}
	raw, err := os.ReadFile(mainConfPath)
	if err != nil {
		return
	}
	lines := strings.Split(string(raw), "\n")
	out := make([]string, 0, len(lines))
	for _, line := range lines {
		trimmed := strings.TrimSpace(line)
		if trimmed == "# managed by zeropanel" {
			continue
		}
		if strings.HasPrefix(trimmed, "include ") && strings.Contains(trimmed, "zeropanel/sites/*.conf") {
			continue
		}
		out = append(out, line)
	}
	if len(out) != len(lines) {
		_ = os.WriteFile(mainConfPath, []byte(strings.Join(out, "\n")), 0o644)
	}
}

func cleanPanelCron(plat system.Platform, cfg *config.Config, mode CronCleanMode) {
	var cronFile string
	isAlpine := plat != nil && plat.Info().Family == "alpine"
	if os.Geteuid() == 0 {
		if isAlpine {
			cronFile = "/etc/crontabs/root"
		} else {
			cronFile = "/etc/cron.d/zeropanel"
		}
	} else if cfg != nil {
		cronFile = filepath.Join(cfg.Paths.DataDir, "cron", "zeropanel.crontab")
	}
	if cronFile == "" || !fileExists(cronFile) {
		return
	}

	raw, err := os.ReadFile(cronFile)
	if err != nil {
		return
	}

	if mode == CronDelete {
		if isAlpine {
			cleaned := sysCron.ReplaceManagedBlock(string(raw), nil)
			_ = os.WriteFile(cronFile, []byte(cleaned), 0o600)
		} else {
			_ = os.Remove(cronFile)
		}
		return
	}

	// CronCommentOut: comment out active ZeroPanel cron lines while keeping non-ZeroPanel lines intact
	lines := strings.Split(string(raw), "\n")
	inBlock := false
	for i, line := range lines {
		trimmed := strings.TrimSpace(line)
		if trimmed == "# === BEGIN ZEROPANEL MANAGED BLOCK ===" {
			inBlock = true
			continue
		}
		if trimmed == "# === END ZEROPANEL MANAGED BLOCK ===" {
			inBlock = false
			continue
		}
		if isAlpine && !inBlock {
			continue
		}
		if trimmed == "" || strings.HasPrefix(trimmed, "#") ||
			strings.HasPrefix(trimmed, "SHELL=") || strings.HasPrefix(trimmed, "PATH=") {
			continue
		}
		lines[i] = "# [disabled on zeropanel uninstall] " + line
	}
	perm := os.FileMode(0o644)
	if isAlpine {
		perm = 0o600
	}
	_ = os.WriteFile(cronFile, []byte(strings.Join(lines, "\n")), perm)
}
