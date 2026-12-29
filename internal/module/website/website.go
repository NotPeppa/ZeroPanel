package website

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"os"
	"path/filepath"
	"regexp"
	"strconv"
	"strings"
	"sync"
	"syscall"

	"github.com/NotPeppa/ZeroPanel/internal/config"
	"github.com/NotPeppa/ZeroPanel/internal/ipc"
	phpMod "github.com/NotPeppa/ZeroPanel/internal/module/php"
	"github.com/NotPeppa/ZeroPanel/internal/security"
	"github.com/NotPeppa/ZeroPanel/internal/store"
	"github.com/NotPeppa/ZeroPanel/internal/system"
	sysExec "github.com/NotPeppa/ZeroPanel/internal/system/exec"
	"github.com/NotPeppa/ZeroPanel/internal/system/svc"
	"github.com/NotPeppa/ZeroPanel/internal/task"
	"github.com/NotPeppa/ZeroPanel/internal/webserver"
	"github.com/NotPeppa/ZeroPanel/internal/webserver/caddy"
	"github.com/NotPeppa/ZeroPanel/internal/webserver/nginx"
)

var domainSyntaxRe = regexp.MustCompile(`^(\*\.)?[a-zA-Z0-9]([a-zA-Z0-9-]{0,61}[a-zA-Z0-9])?(\.[a-zA-Z0-9]([a-zA-Z0-9-]{0,61}[a-zA-Z0-9])?)*$`)

type Module struct {
	plat     system.Platform
	cfg      *config.Config
	store    *store.Store
	tasks    *task.Manager
	runner   *sysExec.Runner
	ngEngine *nginx.Engine
	cdEngine *caddy.Engine
	engines  map[string]webserver.WebServer
	engineMu sync.Mutex
}

func New(plat system.Platform, cfg *config.Config, st *store.Store, tasks *task.Manager, runner *sysExec.Runner) *Module {
	ng := nginx.New(plat, runner, cfg.Paths.DataDir, cfg.Paths.RunDir)
	cd := caddy.New(plat, runner, cfg.Paths.DataDir, cfg.Paths.RunDir)
	return &Module{
		plat:     plat,
		cfg:      cfg,
		store:    st,
		tasks:    tasks,
		runner:   runner,
		ngEngine: ng,
		cdEngine: cd,
		engines: map[string]webserver.WebServer{
			"nginx": ng,
			"caddy": cd,
		},
	}
}

func (m *Module) ID() string                                 { return "website" }
func (m *Module) Name() string                               { return "网站管理" }
func (m *Module) Available(p system.Platform) (bool, string) { return true, "" }
func (m *Module) Start(ctx context.Context) error {
	_ = os.MkdirAll(m.acmeWebroot(), 0o755)
	active, err := m.store.GetActiveWebServer(ctx)
	if err == nil && active == "caddy" && os.Geteuid() == 0 {
		if state, _ := m.cdEngine.Detect(); state.Installed {
			err = m.cdEngine.MigrateService(ctx)
		}
	}
	return errors.Join(err, SyncAllAppServices(ctx, m.plat, m.cfg, m.store))
}
func (m *Module) Stop(ctx context.Context) error { return nil }

func (m *Module) acmeWebroot() string {
	return filepath.Join(m.cfg.Paths.DataDir, "acme-webroot")
}

func (m *Module) defaultSitesBaseDir() string {
	if os.Geteuid() == 0 {
		return "/var/www"
	}
	return filepath.Join(m.cfg.Paths.DataDir, "www")
}

// ReloadActiveEngine reloads or re-applies the active web server (used by cert renewals and CLI).
func (m *Module) ReloadActiveEngine() error {
	return m.ReapplyActiveConfig(context.Background())
}

func (m *Module) ReapplyActiveConfig(ctx context.Context) error {
	m.engineMu.Lock()
	defer m.engineMu.Unlock()

	// Reconcile per-site PHP-FPM pools across PHP versions first (§9.3)
	if err := phpMod.SyncAllFPMPools(ctx, m.plat, m.cfg, m.store); err != nil {
		return err
	}
	// Reconcile per-site Java/Python system services (§9.3.2)
	if err := SyncAllAppServices(ctx, m.plat, m.cfg, m.store); err != nil {
		return err
	}

	engName, err := m.store.GetActiveWebServer(ctx)
	if err != nil {
		return err
	}
	if engName == "" {
		engName = "nginx"
		_ = m.store.SetActiveWebServer(ctx, engName)
	}
	eng, ok := m.engines[engName]
	if !ok {
		return fmt.Errorf("未知的 Web 服务器引擎 %q", engName)
	}

	sites, err := m.store.ListSites(ctx)
	if err != nil {
		return err
	}
	certsList, err := m.store.ListCertificates(ctx)
	if err != nil {
		return err
	}
	certMap := make(map[int64]store.Certificate, len(certsList))
	for _, c := range certsList {
		certMap[c.ID] = c
	}

	bundle, err := eng.Render(sites, certMap, m.acmeWebroot())
	if err != nil {
		return err
	}
	return eng.Apply(bundle)
}

func (m *Module) Register(mux *http.ServeMux) {
	// Web server engine status, selection, versioned installation & uninstallation
	mux.HandleFunc("GET /api/v1/nodes/{node}/webserver", m.handleGetWebServer)
	mux.HandleFunc("GET /api/v1/nodes/{node}/webserver/caddy/releases", m.handleGetCaddyReleases)
	mux.HandleFunc("POST /api/v1/nodes/{node}/webserver/select", m.handleSelectWebServer)
	mux.HandleFunc("POST /api/v1/nodes/{node}/webserver/install", m.handleInstallWebServer)
	mux.HandleFunc("DELETE /api/v1/nodes/{node}/webserver/{engine}", m.handleUninstallWebServer)
	mux.HandleFunc("GET /api/v1/nodes/{node}/webserver/{engine}/external", m.handleListExternalWebConfigs)
	mux.HandleFunc("GET /api/v1/nodes/{node}/webserver/{engine}/external/file", m.handleReadExternalWebFile)
	mux.HandleFunc("PUT /api/v1/nodes/{node}/webserver/{engine}/external/file", m.handleSaveExternalWebFile)
	mux.HandleFunc("POST /api/v1/nodes/{node}/webserver/{engine}/external/adopt", m.handleAdoptExternalWebFiles)

	// Websites CRUD, Dynamic Language Runtimes & Site Users / Permissions (§9.3.1 & §9.3.2)
	mux.HandleFunc("GET /api/v1/nodes/{node}/site-users", m.handleListSiteUsers)
	mux.HandleFunc("GET /api/v1/nodes/{node}/sites/runtimes", m.handleGetSiteRuntimes)
	mux.HandleFunc("GET /api/v1/nodes/{node}/runtimes/adoptium/releases", m.handleGetAdoptiumReleases)
	mux.HandleFunc("POST /api/v1/nodes/{node}/runtimes/install", m.handleInstallRuntime)
	mux.HandleFunc("POST /api/v1/nodes/{node}/runtimes/custom", m.handleRegisterCustomRuntime)
	mux.HandleFunc("DELETE /api/v1/nodes/{node}/runtimes/{id}", m.handleDeleteRuntime)
	mux.HandleFunc("GET /api/v1/nodes/{node}/sites", m.handleListSites)
	mux.HandleFunc("POST /api/v1/nodes/{node}/sites", m.handleCreateSite)
	mux.HandleFunc("PUT /api/v1/nodes/{node}/sites/{id}", m.handleUpdateSite)
	mux.HandleFunc("POST /api/v1/nodes/{node}/sites/{id}/toggle", m.handleToggleSite)
	mux.HandleFunc("GET /api/v1/nodes/{node}/sites/{id}/preview", m.handlePreviewConfig)
	mux.HandleFunc("PUT /api/v1/nodes/{node}/sites/{id}/config", m.handleUpdateSiteConfig)
	mux.HandleFunc("GET /api/v1/nodes/{node}/sites/{id}/permissions/preview", m.handlePermissionsPreview)
	mux.HandleFunc("POST /api/v1/nodes/{node}/sites/{id}/permissions/fix", m.handlePermissionsFix)
	mux.HandleFunc("POST /api/v1/nodes/{node}/sites/{id}/app/{action}", m.handleSiteAppAction)
	mux.HandleFunc("GET /api/v1/nodes/{node}/sites/{id}/app/logs", m.handleSiteAppLogs)
	mux.HandleFunc("POST /api/v1/nodes/{node}/sites/{id}/python/venv", m.handleBuildPythonVenv)
	mux.HandleFunc("POST /api/v1/nodes/{node}/sites/{id}/python/packages", m.handleInstallPythonPackages)
	mux.HandleFunc("DELETE /api/v1/nodes/{node}/sites/{id}", m.handleDeleteSite)
}

func (m *Module) detectEngineStatus(ctx context.Context, id string) webserver.EngineStatus {
	policy := "all"
	if m.store != nil {
		if p, err := m.store.GetSetting(ctx, "repo_policy"); err == nil && p != "" {
			policy = p
		}
	}
	eng := m.engines[id]
	st, _ := eng.Detect()
	st.VersionOptions = eng.VersionOptions(policy)
	if os.Geteuid() != 0 && m.store != nil {
		if v, err := m.store.GetSetting(ctx, "dev_plugin_"+id); err == nil {
			if v == "1" {
				st.Installed = true
				st.Running = true
				if devVer, vErr := m.store.GetSetting(ctx, "dev_plugin_"+id+"_ver"); vErr == nil && devVer != "" {
					st.Version = devVer
				} else if st.Version == "" {
					st.Version = "dev"
				}
			} else if v == "0" {
				st.Installed = false
				st.Running = false
			}
		}
	}
	return st
}

func (m *Module) handleGetCaddyReleases(w http.ResponseWriter, r *http.Request) {
	versions, online := caddy.FetchUpstreamReleases(r.Context(), nil)
	writeJSON(w, http.StatusOK, map[string]any{
		"online":   online,
		"versions": versions,
	})
}

func (m *Module) handleGetWebServer(w http.ResponseWriter, r *http.Request) {
	ctx := r.Context()
	active, _ := m.store.GetActiveWebServer(ctx)
	if active == "" {
		active = "nginx" // §9.2: Nginx selected by default
	}
	ngSt := m.detectEngineStatus(ctx, "nginx")
	cdSt := m.detectEngineStatus(ctx, "caddy")
	writeJSON(w, http.StatusOK, map[string]any{
		"active_engine": active,
		"engines":       []webserver.EngineStatus{ngSt, cdSt},
	})
}

type engineNotInstalledError struct {
	engineName string
}

func (e *engineNotInstalledError) Error() string {
	return fmt.Sprintf("%s 尚未安装，请先点击【选版本安装】完成安装后再切换", e.engineName)
}

// SwitchEngine performs pre-validated zero-footgun engine handover between Nginx and Caddy:
//  1. Verifies target engine is installed (prevents stopping running engine when target is missing).
//  2. Reconciles PHP-FPM pools & Java/Python services without restarting running backends.
//  3. Renders & syntax-validates (`nginx -t` / `caddy validate`) the new bundle BEFORE stopping previous engine.
//  4. Stops & disables previous engine (releasing 80/443), applies new bundle, enables & starts target engine.
//  5. Automatically rolls back and restarts previous engine if target apply/start fails.
func (m *Module) SwitchEngine(ctx context.Context, target string) ([]string, error) {
	m.engineMu.Lock()
	defer m.engineMu.Unlock()

	target = strings.ToLower(strings.TrimSpace(target))
	targetEng, ok := m.engines[target]
	if !ok {
		return nil, fmt.Errorf("engine 必须为 nginx 或 caddy")
	}

	if !m.detectEngineStatus(ctx, target).Installed {
		return nil, &engineNotInstalledError{engineName: targetEng.Name()}
	}

	prev, err := m.store.GetActiveWebServer(ctx)
	if err != nil {
		return nil, err
	}
	if prev == "" {
		prev = "nginx"
	}

	if err := SyncAllAppServices(ctx, m.plat, m.cfg, m.store); err != nil {
		return nil, err
	}

	sites, err := m.store.ListSites(ctx)
	if err != nil {
		return nil, err
	}
	certsList, err := m.store.ListCertificates(ctx)
	if err != nil {
		return nil, err
	}
	certMap := make(map[int64]store.Certificate, len(certsList))
	for _, c := range certsList {
		certMap[c.ID] = c
	}

	var warnings []string
	if target == "caddy" {
		for _, s := range sites {
			if s.Enabled && strings.TrimSpace(s.CustomConfig) != "" {
				warnings = append(warnings, fmt.Sprintf("站点 %q 含有 Nginx 专属自定义片段，在 Caddy 引擎下不会生效", s.Name))
			}
		}
	}

	// Pre-flight render & syntax check BEFORE touching the currently running engine
	bundle, err := targetEng.Render(sites, certMap, m.acmeWebroot())
	if err != nil {
		return nil, err
	}
	if err := targetEng.Validate(bundle); err != nil {
		return nil, fmt.Errorf("%s 切换前配置预检未通过（当前运行引擎未受影响）: %w", targetEng.Name(), err)
	}

	if target == "caddy" && os.Geteuid() == 0 {
		if err := m.cdEngine.EnsureServiceAccount(); err != nil {
			return nil, err
		}
	}

	prevOtherInstalled := prev != "" && prev != target && m.detectEngineStatus(ctx, prev).Installed
	var prevState, targetState system.ServiceStatus
	if os.Geteuid() == 0 {
		if prevOtherInstalled {
			prevState, err = m.plat.Service().Status(prev)
			if err != nil {
				return nil, err
			}
		}
		targetState, err = m.plat.Service().Status(target)
		if err != nil {
			return nil, err
		}
	}
	var prevStopped, prevDisabled, targetApplied, targetEnabled bool

	repairPermissions := os.Geteuid() == 0 && (target == "caddy" || prev == "caddy")
	original := make([]map[string]security.SafeStat, len(sites))
	apply := func() error {
		if prevState.Running {
			prevStopped = true
			if err := m.plat.Service().Stop(prev); err != nil {
				return err
			}
		}
		if prevState.Enabled {
			prevDisabled = true
			if err := m.plat.Service().Disable(prev); err != nil {
				return err
			}
		}
		if repairPermissions {
			for i, site := range sites {
				if !site.Enabled {
					continue
				}
				original[i] = make(map[string]security.SafeStat)
				if _, err := inspectOrFixSitePermissions(m.plat, site, target, true, original[i]); err != nil {
					return fmt.Errorf("修复站点 %q 的访问权限: %w", site.Name, err)
				}
			}
		}
		return phpMod.WithFPMPoolsForEngine(ctx, m.plat, m.cfg, m.store, target, func() error {
			targetApplied = true
			if err := targetEng.Apply(bundle); err != nil {
				return err
			}
			if os.Geteuid() == 0 {
				st, err := m.plat.Service().Status(target)
				if err != nil {
					return err
				}
				if !st.Running {
					if err := m.plat.Service().Start(target); err != nil {
						return err
					}
				}
				if !targetState.Enabled {
					targetEnabled = true
					if err := m.plat.Service().Enable(target); err != nil {
						return err
					}
				}
			}
			return m.store.SetActiveWebServer(ctx, target)
		})
	}
	if err := apply(); err != nil {
		var recoverErr error
		if os.Geteuid() == 0 && targetApplied && !targetState.Running {
			recoverErr = errors.Join(recoverErr, m.plat.Service().Stop(target))
		}
		if targetEnabled {
			recoverErr = errors.Join(recoverErr, m.plat.Service().Disable(target))
		}
		for i := len(sites) - 1; i >= 0; i-- {
			if restoreErr := restoreSitePermissions(sites[i].RootDir, original[i]); restoreErr != nil {
				recoverErr = errors.Join(recoverErr, fmt.Errorf("恢复站点 %q 的访问权限: %w", sites[i].Name, restoreErr))
			}
		}
		if prevDisabled {
			recoverErr = errors.Join(recoverErr, m.plat.Service().Enable(prev))
		}
		if prevStopped {
			recoverErr = errors.Join(recoverErr, m.plat.Service().Start(prev))
		}
		if recoverErr != nil {
			err = errors.Join(err, fmt.Errorf("恢复原引擎 %s 时发生错误: %w", strings.ToUpper(prev), recoverErr))
		}
		return nil, fmt.Errorf("切换至 %s 失败: %w", targetEng.Name(), err)
	}
	if repairPermissions {
		for _, site := range sites {
			if site.Enabled && site.RootDir != "" {
				uid, gid := sitePermissionOwners(site, target)
				labelSitePermissions(m.plat, site, uid, gid)
			}
		}
	}
	return warnings, nil
}

func (m *Module) handleSelectWebServer(w http.ResponseWriter, r *http.Request) {
	var req struct {
		Engine string `json:"engine"` // "nginx" | "caddy"
	}
	if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
		writeErr(w, http.StatusBadRequest, "INVALID_JSON", "请求格式无效")
		return
	}
	target := strings.ToLower(strings.TrimSpace(req.Engine))
	if target != "nginx" && target != "caddy" {
		writeErr(w, http.StatusBadRequest, "INVALID_ENGINE", "engine 必须为 nginx 或 caddy")
		return
	}

	prev, _ := m.store.GetActiveWebServer(r.Context())
	warnings, err := m.SwitchEngine(r.Context(), target)
	if err != nil {
		if _, notInst := err.(*engineNotInstalledError); notInst {
			writeErr(w, http.StatusBadRequest, "ENGINE_NOT_INSTALLED", err.Error())
			return
		}
		writeErr(w, http.StatusBadRequest, "SWITCH_ENGINE_FAILED", err.Error())
		return
	}

	m.audit(r, "webserver.select", target, "success", "from="+prev)
	writeJSON(w, http.StatusOK, map[string]any{
		"active_engine": target,
		"warnings":      warnings,
	})
}

func (m *Module) handleInstallWebServer(w http.ResponseWriter, r *http.Request) {
	var req struct {
		Engine  string `json:"engine"`
		Version string `json:"version"`
	}
	if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
		writeErr(w, http.StatusBadRequest, "INVALID_JSON", "请求格式无效")
		return
	}
	target := strings.ToLower(strings.TrimSpace(req.Engine))
	chosenVer := strings.TrimSpace(req.Version)
	eng, ok := m.engines[target]
	if !ok {
		writeErr(w, http.StatusBadRequest, "INVALID_ENGINE", "仅支持安装 nginx 或 caddy")
		return
	}

	policy := "all"
	if m.store != nil {
		if p, err := m.store.GetSetting(r.Context(), "repo_policy"); err == nil && p != "" {
			policy = p
		}
	}
	if policy == "distro_only" && chosenVer != "" && chosenVer != "distro" && !strings.HasPrefix(chosenVer, "module:") {
		writeErr(w, http.StatusForbidden, "REPO_POLICY_BLOCKED", "当前已开启仅使用发行版自带源 (distro_only) 策略，请选择系统默认源或模块流版本")
		return
	}

	actor, ip := m.actorIP(r)
	tRec, err := m.tasks.Submit(r.Context(), "webserver.install."+target, "pkg", actor, func(ctx context.Context, logOut io.Writer, setProgress func(int)) error {
		verNote := chosenVer
		if verNote == "" {
			verNote = "default"
		}
		fmt.Fprintf(logOut, "Installing %s (version/track=%s)...\n", eng.Name(), verNote)
		setProgress(15)
		if err := eng.InstallVersion(ctx, chosenVer, logOut); err != nil {
			_ = m.store.WriteAudit(ctx, actor, ip, "webserver.install", target, "failed", err.Error())
			return err
		}
		setProgress(85)
		if os.Geteuid() != 0 && m.store != nil {
			_ = m.store.SetSetting(ctx, "dev_plugin_"+target, "1")
			devLabel := chosenVer
			switch devLabel {
			case "", "mainline":
				if target == "nginx" {
					devLabel = "1.27 (mainline)"
				} else {
					devLabel = caddy.BuiltinCaddyReleases[0]
				}
			case "stable":
				devLabel = "1.26 (stable)"
			case "distro":
				devLabel = "distro"
			default:
				devLabel = strings.TrimPrefix(strings.TrimPrefix(devLabel, "module:"), "v")
			}
			_ = m.store.SetSetting(ctx, "dev_plugin_"+target+"_ver", devLabel)
		}
		prevActive, _ := m.store.GetActiveWebServer(ctx)
		prevOtherInstalled := prevActive != "" && prevActive != target && m.detectEngineStatus(ctx, prevActive).Installed
		if prevOtherInstalled {
			// Another engine is actively serving production traffic: keep it running and park the newly installed engine until user clicks Switch
			if os.Geteuid() == 0 {
				_ = m.plat.Service().Stop(target)
				_ = m.plat.Service().Disable(target)
			}
			fmt.Fprintf(logOut, "==> 检测到当前正由 %s 托管站点，已保持现网引擎在线；您可随时点击【切换为 %s】一键接管。\n", strings.ToUpper(prevActive), eng.Name())
		} else {
			if _, err := m.SwitchEngine(ctx, target); err != nil {
				return err
			}
		}
		_ = m.store.WriteAudit(ctx, actor, ip, "webserver.install", target, "success", "version="+verNote)
		return nil
	})
	if err != nil {
		writeErr(w, http.StatusInternalServerError, "TASK_SUBMIT_FAILED", err.Error())
		return
	}
	writeJSON(w, http.StatusAccepted, map[string]any{"task_id": tRec.ID})
}

func (m *Module) handleUninstallWebServer(w http.ResponseWriter, r *http.Request) {
	target := strings.ToLower(strings.TrimSpace(r.PathValue("engine")))
	eng, ok := m.engines[target]
	if !ok {
		writeErr(w, http.StatusBadRequest, "INVALID_ENGINE", "仅支持卸载 nginx 或 caddy")
		return
	}
	actor, ip := m.actorIP(r)
	tRec, err := m.tasks.Submit(r.Context(), "webserver.uninstall."+target, "pkg", actor, func(ctx context.Context, logOut io.Writer, setProgress func(int)) error {
		setProgress(20)
		if os.Geteuid() == 0 {
			fmt.Fprintf(logOut, "==> 正在停止并禁用 %s 服务...\n", eng.Name())
			_ = m.plat.Service().Stop(target)
			_ = m.plat.Service().Disable(target)
			setProgress(50)
			if target == "caddy" {
				_ = os.Remove("/etc/systemd/system/caddy.service.d/zeropanel.conf")
				_ = os.Remove("/etc/systemd/system/caddy.service.d")
				if _, statErr := os.Stat("/usr/local/bin/caddy"); statErr == nil {
					fmt.Fprintln(logOut, "==> 检测到官方预编译 Caddy 二进制，正在清理服务单元与可执行文件...")
					_ = m.plat.Service().Uninstall("caddy")
					_ = os.Remove("/usr/local/bin/caddy")
					if linkDest, lErr := os.Readlink("/usr/bin/caddy"); lErr == nil && linkDest == "/usr/local/bin/caddy" {
						_ = os.Remove("/usr/bin/caddy")
					}
				}
				if okPkg, _, _ := m.plat.Pkg().IsInstalled("caddy"); okPkg {
					_ = m.plat.Pkg().Remove(ctx, []string{"caddy"}, logOut)
				}
			} else {
				fmt.Fprintf(logOut, "==> 正在卸载 %s 软件包并清理仓库配置...\n", eng.Name())
				_ = os.Remove("/etc/apt/sources.list.d/zeropanel-nginx.list")
				_ = os.Remove("/etc/apt/preferences.d/99zeropanel-nginx")
				_ = os.Remove("/etc/yum.repos.d/zeropanel-nginx.repo")
				if err := m.plat.Pkg().Remove(ctx, []string{target}, logOut); err != nil {
					_ = m.store.WriteAudit(ctx, actor, ip, "webserver.uninstall", target, "failed", err.Error())
					return err
				}
			}
		} else {
			fmt.Fprintf(logOut, "[dev-mode] 模拟卸载 %s...\n", eng.Name())
			if m.store != nil {
				_ = m.store.SetSetting(ctx, "dev_plugin_"+target, "0")
				_ = m.store.DeleteSetting(ctx, "dev_plugin_"+target+"_ver")
			}
		}
		other := "caddy"
		if target == "caddy" {
			other = "nginx"
		}
		if m.detectEngineStatus(ctx, other).Installed {
			_ = m.store.SetActiveWebServer(ctx, other)
			_ = m.ReapplyActiveConfig(ctx)
		}
		setProgress(100)
		_ = m.store.WriteAudit(ctx, actor, ip, "webserver.uninstall", target, "success", "")
		fmt.Fprintf(logOut, "==> %s 已卸载。\n", eng.Name())
		return nil
	})
	if err != nil {
		writeErr(w, http.StatusInternalServerError, "TASK_SUBMIT_FAILED", err.Error())
		return
	}
	writeJSON(w, http.StatusAccepted, map[string]any{"task_id": tRec.ID})
}

func (m *Module) handleListSites(w http.ResponseWriter, r *http.Request) {
	sites, err := m.store.ListSites(r.Context())
	if err != nil {
		writeErr(w, http.StatusInternalServerError, "DB_ERROR", err.Error())
		return
	}
	if sites == nil {
		sites = []store.Site{}
	}
	active, _ := m.store.GetActiveWebServer(r.Context())
	if active == "" {
		active = "nginx"
	}
	writeJSON(w, http.StatusOK, map[string]any{
		"active_engine": active,
		"items":         sites,
	})
}

type sitePayload struct {
	Name           string   `json:"name"`
	Domains        []string `json:"domains"`
	SiteType       string   `json:"site_type"` // "static" | "proxy" | "php" | "java" | "python"
	RootDir        string   `json:"root_dir"`
	ProxyUpstream  string   `json:"proxy_upstream"`
	PHPVersion     string   `json:"php_version"`
	SiteUser       string   `json:"site_user"`
	WritableDirs   []string `json:"writable_dirs"`
	FPMMaxChildren int      `json:"fpm_max_children"`
	AppPort        int      `json:"app_port"`
	AppRuntime     string   `json:"app_runtime"`
	PythonRuntime  string   `json:"python_runtime"`
	AppEntry       string   `json:"app_entry"`
	AppArgs        string   `json:"app_args"`
	AppEnv         string   `json:"app_env"`
	InitPythonVenv bool     `json:"init_python_venv"`
	CertID         int64    `json:"cert_id"`
	ForceHTTPS     bool     `json:"force_https"`
	HTTP2Enabled   *bool    `json:"http2_enabled"`
	GzipEnabled    *bool    `json:"gzip_enabled"`
	IndexFiles     string   `json:"index_files"`
	CustomConfig   string   `json:"custom_config"`
	Enabled        *bool    `json:"enabled"`
}

func (m *Module) normalizeAndValidateSite(ctx context.Context, req *sitePayload, excludeSiteID int64) ([]string, error) {
	domains := cleanSiteDomains(req.Domains)
	if len(domains) == 0 {
		return nil, fmt.Errorf("请至少填写一个站点域名")
	}
	for _, d := range domains {
		if !domainSyntaxRe.MatchString(d) && d != "localhost" {
			return nil, fmt.Errorf("无效域名格式 %q", d)
		}
	}

	// Check domain uniqueness across all sites (§12: SITE_DOMAIN_EXISTS)
	existingSites, err := m.store.ListSites(ctx)
	if err != nil {
		return nil, err
	}
	taken := make(map[string]int64)
	for _, s := range existingSites {
		if s.ID == excludeSiteID {
			continue
		}
		for _, d := range s.Domains {
			taken[strings.ToLower(d)] = s.ID
		}
	}
	for _, d := range domains {
		if _, exists := taken[d]; exists {
			return nil, errDomainExists(d)
		}
	}

	req.Name = strings.TrimSpace(req.Name)
	if req.Name == "" {
		req.Name = domains[0]
	}
	req.SiteType = strings.ToLower(strings.TrimSpace(req.SiteType))
	if req.SiteType == "" {
		req.SiteType = "static"
	}

	switch req.SiteType {
	case "static", "php":
		if strings.TrimSpace(req.RootDir) == "" {
			safeDirName := strings.ReplaceAll(domains[0], "*.", "wildcard.")
			req.RootDir = filepath.Join(m.defaultSitesBaseDir(), safeDirName)
		} else {
			req.RootDir = filepath.Clean("/" + strings.TrimSpace(req.RootDir))
		}
		if req.SiteType == "php" {
			req.PHPVersion = strings.TrimSpace(req.PHPVersion)
			if req.PHPVersion == "" {
				return nil, fmt.Errorf("PHP 网站必须选择已安装的 PHP 版本")
			}
			rt, err := m.store.GetPHPRuntime(ctx, req.PHPVersion)
			if err != nil || !rt.Installed {
				return nil, fmt.Errorf("PHP %s 尚未安装，请先在 PHP 运行时页面安装该版本", req.PHPVersion)
			}
			resolvedUser, err := EnsureSiteUser(ctx, m.plat, m.store, req.SiteUser, domains[0])
			if err != nil {
				return nil, err
			}
			req.SiteUser = resolvedUser
			if req.FPMMaxChildren <= 0 {
				req.FPMMaxChildren = 10
			}
		} else if strings.TrimSpace(req.SiteUser) != "" {
			if err := m.plat.Users().ValidateSiteUser(req.SiteUser); err != nil {
				return nil, err
			}
		}
	case "java", "python":
		if strings.TrimSpace(req.RootDir) == "" {
			safeDirName := strings.ReplaceAll(domains[0], "*.", "wildcard.")
			req.RootDir = filepath.Join(m.defaultSitesBaseDir(), safeDirName)
		} else {
			req.RootDir = filepath.Clean("/" + strings.TrimSpace(req.RootDir))
		}
		usedPorts := make(map[int]string)
		for _, s := range existingSites {
			if s.ID == excludeSiteID {
				continue
			}
			if (s.SiteType == "java" || s.SiteType == "python") && s.AppPort > 0 {
				usedPorts[s.AppPort] = s.Name
			}
		}
		if req.AppPort == 0 {
			startPort := 8080
			if req.SiteType == "python" {
				startPort = 8000
			}
			for p := startPort; p < startPort+500; p++ {
				if p != m.cfg.Server.Port && usedPorts[p] == "" {
					req.AppPort = p
					break
				}
			}
		}
		if ownerName, conflict := usedPorts[req.AppPort]; conflict {
			return nil, fmt.Errorf("应用监听端口 %d 已被网站 %q 占用，请更换端口", req.AppPort, ownerName)
		}

		resolvedUser, err := EnsureSiteUser(ctx, m.plat, m.store, req.SiteUser, domains[0])
		if err != nil {
			return nil, err
		}
		req.SiteUser = resolvedUser

		req.AppRuntime = strings.TrimSpace(req.AppRuntime)
		req.PythonRuntime = strings.TrimSpace(req.PythonRuntime)
		req.AppEntry = strings.TrimSpace(req.AppEntry)
		req.AppArgs = strings.TrimSpace(req.AppArgs)
		if req.SiteType == "java" {
			if req.AppRuntime == "" {
				req.AppRuntime = "system"
			}
			if req.AppEntry == "" {
				req.AppEntry = "app.jar"
			}
			if req.AppArgs == "" {
				req.AppArgs = "-Xms128m -Xmx512m"
			}
		} else {
			if req.AppRuntime == "" {
				req.AppRuntime = "uvicorn"
			}
			if req.AppEntry == "" {
				switch strings.ToLower(req.AppRuntime) {
				case "gunicorn":
					req.AppEntry = "app:app"
				case "python":
					req.AppEntry = "app.py"
				default:
					req.AppEntry = "main:app"
				}
			}
		}

		if _, _, err := BuildAppServiceSpecWithStore(ctx, m.plat, m.cfg, m.store, store.Site{
			ID:            1,
			Name:          req.Name,
			SiteType:      req.SiteType,
			RootDir:       req.RootDir,
			SiteUser:      req.SiteUser,
			AppPort:       req.AppPort,
			AppRuntime:    req.AppRuntime,
			PythonRuntime: req.PythonRuntime,
			AppEntry:      req.AppEntry,
			AppArgs:       req.AppArgs,
			AppEnv:        req.AppEnv,
		}); err != nil {
			return nil, err
		}
		req.ProxyUpstream = fmt.Sprintf("http://127.0.0.1:%d", req.AppPort)
	case "proxy":
		u, err := url.Parse(strings.TrimSpace(req.ProxyUpstream))
		if err != nil || (u.Scheme != "http" && u.Scheme != "https") || u.Host == "" {
			return nil, fmt.Errorf("反向代理必须填写有效的上游地址（如 http://127.0.0.1:3000）")
		}
		req.ProxyUpstream = strings.TrimSpace(req.ProxyUpstream)
	default:
		return nil, fmt.Errorf("不支持的网站类型 %q", req.SiteType)
	}

	if req.CertID > 0 {
		if _, err := m.store.GetCertificate(ctx, req.CertID); err != nil {
			return nil, fmt.Errorf("关联的 SSL 证书 #%d 不存在", req.CertID)
		}
	} else {
		req.ForceHTTPS = false
	}

	if strings.TrimSpace(req.IndexFiles) == "" {
		if req.SiteType == "php" {
			req.IndexFiles = "index.php index.html index.htm"
		} else {
			req.IndexFiles = "index.html index.htm"
		}
	}
	return domains, nil
}

type domainExistsError struct {
	domain string
}

func errDomainExists(d string) error { return &domainExistsError{domain: d} }
func (e *domainExistsError) Error() string {
	return fmt.Sprintf("域名 %s 已被其他网站使用", e.domain)
}

func (m *Module) handleCreateSite(w http.ResponseWriter, r *http.Request) {
	var req sitePayload
	if err := json.NewDecoder(http.MaxBytesReader(w, r.Body, 128*1024)).Decode(&req); err != nil {
		writeErr(w, http.StatusBadRequest, "INVALID_JSON", "请求格式无效")
		return
	}
	domains, err := m.normalizeAndValidateSite(r.Context(), &req, 0)
	if err != nil {
		if _, ok := err.(*domainExistsError); ok {
			writeErr(w, http.StatusConflict, "SITE_DOMAIN_EXISTS", err.Error())
			return
		}
		writeErr(w, http.StatusBadRequest, "INVALID_SITE", err.Error())
		return
	}

	h2 := true
	if req.HTTP2Enabled != nil {
		h2 = *req.HTTP2Enabled
	}
	gz := true
	if req.GzipEnabled != nil {
		gz = *req.GzipEnabled
	}
	en := true
	if req.Enabled != nil {
		en = *req.Enabled
	}

	// Prepare root_dir and default welcome/starter files for hosted sites
	if req.SiteType == "static" || req.SiteType == "php" || req.SiteType == "java" || req.SiteType == "python" {
		if err := os.MkdirAll(req.RootDir, 0o750); err != nil {
			writeErr(w, http.StatusBadRequest, "MKDIR_ROOT_FAILED", fmt.Sprintf("创建网站根目录失败: %v", err))
			return
		}
		switch req.SiteType {
		case "php":
			indexPHP := filepath.Join(req.RootDir, "index.php")
			phpWelcome := fmt.Sprintf("<?php\necho '<h1>%s (PHP ' . PHP_VERSION . ') 已就绪</h1>';\n", domains[0])
			if wf, err := os.OpenFile(indexPHP, os.O_CREATE|os.O_EXCL|os.O_WRONLY|syscall.O_NOFOLLOW, 0o640); err == nil {
				_, _ = wf.WriteString(phpWelcome)
				_ = wf.Close()
			}
		case "static":
			indexFile := filepath.Join(req.RootDir, "index.html")
			welcome := fmt.Sprintf(`<!doctype html><html lang="zh-CN"><head><meta charset="utf-8"><title>%s</title></head><body style="font-family:sans-serif;padding:48px;text-align:center"><h1>%s 已就绪</h1><p>Powered by ZeroPanel</p></body></html>`,
				domains[0], domains[0])
			if wf, err := os.OpenFile(indexFile, os.O_CREATE|os.O_EXCL|os.O_WRONLY|syscall.O_NOFOLLOW, 0o640); err == nil {
				_, _ = wf.WriteString(welcome)
				_ = wf.Close()
			}
		case "python":
			writePythonStarterIfEmpty(req.RootDir, req.AppRuntime, req.AppEntry, domains[0])
		}
		activeEng, _ := m.store.GetActiveWebServer(r.Context())
		_, _ = InspectOrFixSitePermissions(m.plat, store.Site{
			RootDir:      req.RootDir,
			SiteUser:     req.SiteUser,
			WritableDirs: cleanRelDirs(req.WritableDirs),
		}, activeEng, true)
	}
	if (req.SiteType == "proxy" || req.SiteType == "java" || req.SiteType == "python") && os.Geteuid() == 0 && m.plat.MAC().Enforcing() {
		_ = m.plat.MAC().SetBoolean("httpd_can_network_connect", true)
	}

	created, err := m.store.CreateSite(r.Context(), &store.Site{
		Name:           req.Name,
		Domains:        domains,
		SiteType:       req.SiteType,
		RootDir:        req.RootDir,
		ProxyUpstream:  req.ProxyUpstream,
		PHPVersion:     req.PHPVersion,
		SiteUser:       req.SiteUser,
		WritableDirs:   cleanRelDirs(req.WritableDirs),
		FPMMaxChildren: req.FPMMaxChildren,
		AppPort:        req.AppPort,
		AppRuntime:     req.AppRuntime,
		PythonRuntime:  req.PythonRuntime,
		AppEntry:       req.AppEntry,
		AppArgs:        req.AppArgs,
		AppEnv:         req.AppEnv,
		CertID:         req.CertID,
		ForceHTTPS:     req.ForceHTTPS,
		HTTP2Enabled:   h2,
		GzipEnabled:    gz,
		IndexFiles:     req.IndexFiles,
		CustomConfig:   req.CustomConfig,
		Enabled:        en,
	})
	if err != nil {
		writeErr(w, http.StatusInternalServerError, "DB_ERROR", err.Error())
		return
	}

	if err := m.ReapplyActiveConfig(r.Context()); err != nil {
		_ = m.store.DeleteSite(r.Context(), created.ID)
		writeErr(w, http.StatusBadRequest, "APPLY_CONFIG_FAILED", err.Error())
		return
	}

	resp := map[string]any{"item": created}
	if req.SiteType == "python" && req.InitPythonVenv {
		if taskID, tErr := m.submitPythonVenvTask(r, *created); tErr == nil {
			resp["venv_task_id"] = taskID
		}
	}

	m.audit(r, "site.create", created.Name, "success", strings.Join(domains, ","))
	writeJSON(w, http.StatusCreated, resp)
}

func (m *Module) handleUpdateSite(w http.ResponseWriter, r *http.Request) {
	id, err := strconv.ParseInt(r.PathValue("id"), 10, 64)
	if err != nil {
		writeErr(w, http.StatusBadRequest, "INVALID_ID", "无效网站 ID")
		return
	}
	prevSite, err := m.store.GetSite(r.Context(), id)
	if err != nil {
		writeErr(w, http.StatusNotFound, "SITE_NOT_FOUND", "网站不存在")
		return
	}

	var req sitePayload
	if err := json.NewDecoder(http.MaxBytesReader(w, r.Body, 128*1024)).Decode(&req); err != nil {
		writeErr(w, http.StatusBadRequest, "INVALID_JSON", "请求格式无效")
		return
	}
	domains, err := m.normalizeAndValidateSite(r.Context(), &req, id)
	if err != nil {
		if _, ok := err.(*domainExistsError); ok {
			writeErr(w, http.StatusConflict, "SITE_DOMAIN_EXISTS", err.Error())
			return
		}
		writeErr(w, http.StatusBadRequest, "INVALID_SITE", err.Error())
		return
	}

	updated := *prevSite
	updated.Name = req.Name
	updated.Domains = domains
	updated.SiteType = req.SiteType
	updated.RootDir = req.RootDir
	updated.ProxyUpstream = req.ProxyUpstream
	updated.PHPVersion = req.PHPVersion
	updated.SiteUser = req.SiteUser
	updated.WritableDirs = cleanRelDirs(req.WritableDirs)
	if req.FPMMaxChildren > 0 {
		updated.FPMMaxChildren = req.FPMMaxChildren
	}
	updated.AppPort = req.AppPort
	updated.AppRuntime = req.AppRuntime
	updated.PythonRuntime = req.PythonRuntime
	updated.AppEntry = req.AppEntry
	updated.AppArgs = req.AppArgs
	updated.AppEnv = req.AppEnv
	updated.CertID = req.CertID
	updated.ForceHTTPS = req.ForceHTTPS
	updated.IndexFiles = req.IndexFiles
	updated.CustomConfig = req.CustomConfig
	if req.HTTP2Enabled != nil {
		updated.HTTP2Enabled = *req.HTTP2Enabled
	}
	if req.GzipEnabled != nil {
		updated.GzipEnabled = *req.GzipEnabled
	}
	if req.Enabled != nil {
		updated.Enabled = *req.Enabled
	}

	// Keep Nginx RawWebConfig SSL directives in sync when the user switches/binds/unbinds
	// a certificate in the site editor (e.g. adopted sites or sites with raw config overrides).
	if rawTrim := strings.TrimSpace(updated.RawWebConfig); rawTrim != "" && !strings.HasPrefix(rawTrim, "{") {
		if updated.CertID > 0 {
			if certRec, cErr := m.store.GetCertificate(r.Context(), updated.CertID); cErr == nil && certRec != nil && certRec.CertPath != "" && certRec.KeyPath != "" {
				if prevSite.CertID != updated.CertID || !nginx.RawConfigHasCertPaths(updated.RawWebConfig, certRec.CertPath, certRec.KeyPath) {
					updated.RawWebConfig = nginx.RewriteRawConfigSSL(updated.RawWebConfig, certRec, updated.HTTP2Enabled)
				}
			}
		} else if prevSite.CertID != 0 {
			updated.RawWebConfig = nginx.RewriteRawConfigSSL(updated.RawWebConfig, nil, false)
		}
	}

	if updated.RootDir != "" && (updated.SiteType == "static" || updated.SiteType == "php" || updated.SiteType == "java" || updated.SiteType == "python") {
		_ = os.MkdirAll(updated.RootDir, 0o750)
	}
	if err := m.store.UpdateSite(r.Context(), &updated); err != nil {
		writeErr(w, http.StatusInternalServerError, "DB_ERROR", err.Error())
		return
	}
	if err := m.ReapplyActiveConfig(r.Context()); err != nil {
		// Rollback DB record to keep single source of truth consistent with Web server (§9.2)
		_ = m.store.UpdateSite(r.Context(), prevSite)
		_ = m.ReapplyActiveConfig(r.Context())
		writeErr(w, http.StatusBadRequest, "APPLY_CONFIG_FAILED", err.Error())
		return
	}
	if prevSite.SiteUser != "" && prevSite.SiteUser != updated.SiteUser {
		RecycleSiteUserIfUnused(r.Context(), m.plat, m.runner, m.store, prevSite.SiteUser)
	}

	m.audit(r, "site.update", updated.Name, "success", fmt.Sprintf("id=%d", id))
	writeJSON(w, http.StatusOK, map[string]any{"item": updated})
}

func (m *Module) handleToggleSite(w http.ResponseWriter, r *http.Request) {
	id, err := strconv.ParseInt(r.PathValue("id"), 10, 64)
	if err != nil {
		writeErr(w, http.StatusBadRequest, "INVALID_ID", "无效网站 ID")
		return
	}
	site, err := m.store.GetSite(r.Context(), id)
	if err != nil {
		writeErr(w, http.StatusNotFound, "SITE_NOT_FOUND", "网站不存在")
		return
	}
	var req struct {
		Enabled bool `json:"enabled"`
	}
	if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
		writeErr(w, http.StatusBadRequest, "INVALID_JSON", "请求格式无效")
		return
	}
	prev := *site
	site.Enabled = req.Enabled
	if err := m.store.UpdateSite(r.Context(), site); err != nil {
		writeErr(w, http.StatusInternalServerError, "DB_ERROR", err.Error())
		return
	}
	if err := m.ReapplyActiveConfig(r.Context()); err != nil {
		_ = m.store.UpdateSite(r.Context(), &prev)
		writeErr(w, http.StatusBadRequest, "APPLY_CONFIG_FAILED", err.Error())
		return
	}
	m.audit(r, "site.toggle", site.Name, "success", fmt.Sprintf("enabled=%v", req.Enabled))
	writeJSON(w, http.StatusOK, map[string]any{"enabled": req.Enabled})
}

func (m *Module) buildSitePreviewPayload(ctx context.Context, site *store.Site) (map[string]any, error) {
	active, _ := m.store.GetActiveWebServer(ctx)
	if active == "" {
		active = "nginx"
	}
	eng := m.engines[active]

	certsList, _ := m.store.ListCertificates(ctx)
	certMap := make(map[int64]store.Certificate, len(certsList))
	for _, c := range certsList {
		certMap[c.ID] = c
	}

	renderOne := func(s store.Site) (string, error) {
		s.Enabled = true
		bundle, err := eng.Render([]store.Site{s}, certMap, m.acmeWebroot())
		if err != nil {
			return "", err
		}
		if active == "caddy" {
			return string(bundle.RawJSON), nil
		}
		for _, data := range bundle.Files {
			return string(data), nil
		}
		return "", nil
	}

	effWeb, err := renderOne(*site)
	if err != nil {
		return nil, err
	}
	cleanSite := *site
	cleanSite.RawWebConfig = ""
	genWeb, _ := renderOne(cleanSite)

	resp := map[string]any{
		"engine":                  active,
		"content":                 effWeb,
		"generated_content":       genWeb,
		"custom_config":           site.CustomConfig,
		"raw_web_config":          site.RawWebConfig,
		"web_override_active":     strings.TrimSpace(site.RawWebConfig) != "",
		"raw_service_unit":        site.RawServiceUnit,
		"service_override_active": strings.TrimSpace(site.RawServiceUnit) != "",
	}

	if site.SiteType == "java" || site.SiteType == "python" {
		if spec, _, sErr := BuildAppServiceSpecWithStore(ctx, m.plat, m.cfg, m.store, *site); sErr == nil {
			var genUnit string
			if m.plat.Service().Name() == "openrc" {
				genUnit = svc.RenderOpenRCScript(spec)
			} else {
				genUnit = svc.RenderSystemdUnit(spec)
			}
			effUnit := genUnit
			if strings.TrimSpace(site.RawServiceUnit) != "" {
				effUnit = strings.TrimRight(site.RawServiceUnit, "\r\n") + "\n"
			}
			resp["service_unit"] = effUnit
			resp["generated_service_unit"] = genUnit
		}
	}
	return resp, nil
}

func (m *Module) handlePreviewConfig(w http.ResponseWriter, r *http.Request) {
	id, err := strconv.ParseInt(r.PathValue("id"), 10, 64)
	if err != nil {
		writeErr(w, http.StatusBadRequest, "INVALID_ID", "无效网站 ID")
		return
	}
	site, err := m.store.GetSite(r.Context(), id)
	if err != nil {
		writeErr(w, http.StatusNotFound, "SITE_NOT_FOUND", "网站不存在")
		return
	}
	resp, err := m.buildSitePreviewPayload(r.Context(), site)
	if err != nil {
		writeErr(w, http.StatusBadRequest, "RENDER_FAILED", err.Error())
		return
	}
	writeJSON(w, http.StatusOK, resp)
}

func (m *Module) handleUpdateSiteConfig(w http.ResponseWriter, r *http.Request) {
	id, err := strconv.ParseInt(r.PathValue("id"), 10, 64)
	if err != nil {
		writeErr(w, http.StatusBadRequest, "INVALID_ID", "无效网站 ID")
		return
	}
	prevSite, err := m.store.GetSite(r.Context(), id)
	if err != nil {
		writeErr(w, http.StatusNotFound, "SITE_NOT_FOUND", "网站不存在")
		return
	}

	var req struct {
		WebMode        string `json:"web_mode"` // "template" | "override"
		CustomConfig   string `json:"custom_config"`
		RawWebConfig   string `json:"raw_web_config"`
		ServiceMode    string `json:"service_mode"` // "template" | "override"
		RawServiceUnit string `json:"raw_service_unit"`
	}
	if err := json.NewDecoder(http.MaxBytesReader(w, r.Body, 512*1024)).Decode(&req); err != nil {
		writeErr(w, http.StatusBadRequest, "INVALID_JSON", "请求格式无效")
		return
	}

	updated := *prevSite
	switch strings.ToLower(strings.TrimSpace(req.WebMode)) {
	case "override":
		if strings.TrimSpace(req.RawWebConfig) == "" {
			writeErr(w, http.StatusBadRequest, "EMPTY_RAW_CONFIG", "开启整份配置接管时，Web 配置内容不能为空")
			return
		}
		updated.RawWebConfig = req.RawWebConfig
	default:
		updated.RawWebConfig = ""
		updated.CustomConfig = req.CustomConfig
	}

	if updated.SiteType == "java" || updated.SiteType == "python" {
		switch strings.ToLower(strings.TrimSpace(req.ServiceMode)) {
		case "override":
			if err := ValidateRawServiceUnit(req.RawServiceUnit); err != nil {
				writeErr(w, http.StatusBadRequest, "INVALID_SERVICE_UNIT", err.Error())
				return
			}
			updated.RawServiceUnit = req.RawServiceUnit
		case "template":
			updated.RawServiceUnit = ""
		}
	}

	if err := m.store.UpdateSite(r.Context(), &updated); err != nil {
		writeErr(w, http.StatusInternalServerError, "DB_ERROR", err.Error())
		return
	}
	if err := m.ReapplyActiveConfig(r.Context()); err != nil {
		// Rollback DB & re-apply previous working state (§9.2)
		_ = m.store.UpdateSite(r.Context(), prevSite)
		_ = m.ReapplyActiveConfig(r.Context())
		writeErr(w, http.StatusBadRequest, "APPLY_CONFIG_FAILED", err.Error())
		return
	}

	m.audit(r, "site.update_config", updated.Name, "success", fmt.Sprintf("id=%d web_mode=%s", id, req.WebMode))
	resp, err := m.buildSitePreviewPayload(r.Context(), &updated)
	if err != nil {
		writeJSON(w, http.StatusOK, map[string]any{"updated": true})
		return
	}
	resp["updated"] = true
	writeJSON(w, http.StatusOK, resp)
}

func (m *Module) handleDeleteSite(w http.ResponseWriter, r *http.Request) {
	id, err := strconv.ParseInt(r.PathValue("id"), 10, 64)
	if err != nil {
		writeErr(w, http.StatusBadRequest, "INVALID_ID", "无效网站 ID")
		return
	}
	site, err := m.store.GetSite(r.Context(), id)
	if err != nil {
		writeErr(w, http.StatusNotFound, "SITE_NOT_FOUND", "网站不存在")
		return
	}
	deleteRoot := r.URL.Query().Get("delete_root") == "1"

	if err := m.store.DeleteSite(r.Context(), id); err != nil {
		writeErr(w, http.StatusInternalServerError, "DB_ERROR", err.Error())
		return
	}
	_ = m.ReapplyActiveConfig(r.Context())

	rootDeleted := false
	rootDeleteSkipped := ""
	if deleteRoot && strings.TrimSpace(site.RootDir) != "" {
		if reason := m.canSafelyDeleteSiteRoot(r.Context(), site.RootDir); reason != "" {
			rootDeleteSkipped = reason
		} else if rmErr := os.RemoveAll(filepath.Clean(site.RootDir)); rmErr != nil {
			rootDeleteSkipped = "删除目录失败: " + rmErr.Error()
		} else {
			rootDeleted = true
		}
	}
	if site.SiteUser != "" {
		RecycleSiteUserIfUnused(r.Context(), m.plat, m.runner, m.store, site.SiteUser)
	}

	auditDetail := ""
	if deleteRoot {
		auditDetail = fmt.Sprintf("delete_root=1 deleted=%v", rootDeleted)
	}
	m.audit(r, "site.delete", site.Name, "success", auditDetail)
	writeJSON(w, http.StatusOK, map[string]any{
		"deleted":             true,
		"root_deleted":        rootDeleted,
		"root_delete_skipped": rootDeleteSkipped,
	})
}

func (m *Module) canSafelyDeleteSiteRoot(ctx context.Context, rawDir string) string {
	clean := filepath.Clean(strings.TrimSpace(rawDir))
	if !filepath.IsAbs(clean) {
		return "网站目录不是绝对路径，已跳过删除"
	}
	baseDir := filepath.Clean(m.defaultSitesBaseDir())
	protected := map[string]bool{
		"/": true, "/bin": true, "/boot": true, "/dev": true, "/etc": true,
		"/home": true, "/lib": true, "/lib64": true, "/media": true, "/mnt": true,
		"/opt": true, "/proc": true, "/root": true, "/run": true, "/sbin": true,
		"/srv": true, "/sys": true, "/tmp": true, "/usr": true, "/var": true,
		"/var/www": true, "/var/www/html": true, "/var/lib": true, "/var/log": true,
		baseDir: true,
	}
	if protected[clean] {
		return "目标路径属于受保护的系统目录，已跳过删除"
	}
	// Require at least 2 path segments (e.g. /www/site or /var/www/site) to avoid wiping top-level dirs.
	parts := strings.Split(strings.Trim(clean, "/"), "/")
	if len(parts) < 2 {
		return "目标路径层级过浅，已跳过删除"
	}
	// Ensure no other remaining site shares the same root_dir.
	if sites, err := m.store.ListSites(ctx); err == nil {
		for _, other := range sites {
			if strings.TrimSpace(other.RootDir) == "" {
				continue
			}
			otherClean := filepath.Clean(strings.TrimSpace(other.RootDir))
			if otherClean == clean || strings.HasPrefix(otherClean, clean+string(os.PathSeparator)) {
				return fmt.Sprintf("目录正被其他站点「%s」使用，已跳过删除", other.Name)
			}
		}
	}
	return ""
}

func (m *Module) handleListSiteUsers(w http.ResponseWriter, r *http.Request) {
	users, err := m.store.ListSiteUsers(r.Context())
	if err != nil {
		writeErr(w, http.StatusInternalServerError, "DB_ERROR", err.Error())
		return
	}
	if users == nil {
		users = []store.SiteUserRecord{}
	}
	writeJSON(w, http.StatusOK, map[string]any{"items": users})
}

func (m *Module) handlePermissionsPreview(w http.ResponseWriter, r *http.Request) {
	id, err := strconv.ParseInt(r.PathValue("id"), 10, 64)
	if err != nil {
		writeErr(w, http.StatusBadRequest, "INVALID_ID", "无效网站 ID")
		return
	}
	site, err := m.store.GetSite(r.Context(), id)
	if err != nil {
		writeErr(w, http.StatusNotFound, "SITE_NOT_FOUND", "网站不存在")
		return
	}
	activeEng, _ := m.store.GetActiveWebServer(r.Context())
	rep, err := InspectOrFixSitePermissions(m.plat, *site, activeEng, false)
	if err != nil {
		writeErr(w, http.StatusBadRequest, "INSPECT_FAILED", err.Error())
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"report": rep})
}

func (m *Module) handlePermissionsFix(w http.ResponseWriter, r *http.Request) {
	m.engineMu.Lock()
	defer m.engineMu.Unlock()
	id, err := strconv.ParseInt(r.PathValue("id"), 10, 64)
	if err != nil {
		writeErr(w, http.StatusBadRequest, "INVALID_ID", "无效网站 ID")
		return
	}
	site, err := m.store.GetSite(r.Context(), id)
	if err != nil {
		writeErr(w, http.StatusNotFound, "SITE_NOT_FOUND", "网站不存在")
		return
	}
	activeEng, _ := m.store.GetActiveWebServer(r.Context())
	rep, err := InspectOrFixSitePermissions(m.plat, *site, activeEng, true)
	if err != nil {
		writeErr(w, http.StatusBadRequest, "FIX_FAILED", err.Error())
		return
	}
	m.audit(r, "site.fix_permissions", site.Name, "success", fmt.Sprintf("fixed=%d", rep.FixedCount))
	writeJSON(w, http.StatusOK, map[string]any{"report": rep})
}

func (m *Module) adoptiumAPIBase() string {
	if v := strings.TrimSpace(os.Getenv("ZP_ADOPTIUM_API_URL")); v != "" {
		return v
	}
	return DefaultAdoptiumAPIBase
}

func (m *Module) handleGetSiteRuntimes(w http.ResponseWriter, r *http.Request) {
	javaList, pyList := ListRuntimeInventory(r.Context(), m.cfg, m.store)
	osJava, osPy := QueryAvailableOSRuntimes(m.plat)
	if javaList == nil {
		javaList = []RuntimeInventoryItem{}
	}
	if pyList == nil {
		pyList = []RuntimeInventoryItem{}
	}
	if osJava == nil {
		osJava = []AvailableOSPackageOption{}
	}
	if osPy == nil {
		osPy = []AvailableOSPackageOption{}
	}
	writeJSON(w, http.StatusOK, map[string]any{
		"java_runtimes":      javaList,
		"python_runtimes":    pyList,
		"os_java_packages":   osJava,
		"os_python_packages": osPy,
		"python_modes": []map[string]string{
			{"value": "uvicorn", "label": "Uvicorn ASGI (FastAPI / Starlette / Litestar)"},
			{"value": "gunicorn", "label": "Gunicorn WSGI (Django / Flask)"},
			{"value": "python", "label": "Python 脚本直启 (python app.py / 自定义服务)"},
		},
	})
}

func (m *Module) handleGetAdoptiumReleases(w http.ResponseWriter, r *http.Request) {
	cat := FetchAdoptiumReleases(r.Context(), m.adoptiumAPIBase())
	writeJSON(w, http.StatusOK, cat)
}

func (m *Module) handleInstallRuntime(w http.ResponseWriter, r *http.Request) {
	var req struct {
		Mode           string   `json:"mode"`            // "adoptium" | "tarball" | "pkg"
		Lang           string   `json:"lang"`            // "java" | "python"
		FeatureVersion int      `json:"feature_version"` // for mode == "adoptium" (e.g. 8, 11, 17, 21, 25...)
		ImageType      string   `json:"image_type"`      // "jre" | "jdk"
		Name           string   `json:"name"`            // for mode == "tarball"
		URL            string   `json:"url"`             // for mode == "tarball"
		SHA256         string   `json:"sha256"`          // optional/recommended for mode == "tarball"
		Version        string   `json:"version"`         // for mode == "pkg"
		Packages       []string `json:"packages"`        // for mode == "pkg"
	}
	if err := json.NewDecoder(http.MaxBytesReader(w, r.Body, 64*1024)).Decode(&req); err != nil {
		writeErr(w, http.StatusBadRequest, "INVALID_JSON", "请求格式无效")
		return
	}
	mode := strings.ToLower(strings.TrimSpace(req.Mode))
	lang := strings.ToLower(strings.TrimSpace(req.Lang))
	if mode == "adoptium" {
		lang = "java"
		if req.FeatureVersion < 8 || req.FeatureVersion > 99 {
			writeErr(w, http.StatusBadRequest, "INVALID_VERSION", "请选择有效的 Java 版本号")
			return
		}
	} else if lang != "java" && lang != "python" {
		writeErr(w, http.StatusBadRequest, "INVALID_LANG", "lang 仅支持 java 或 python")
		return
	}

	if mode == "tarball" {
		uParsed, err := url.Parse(strings.TrimSpace(req.URL))
		host := ""
		if uParsed != nil {
			host = strings.ToLower(uParsed.Hostname())
		}
		isLoopback := host == "127.0.0.1" || host == "localhost" || host == "::1"
		if err != nil || uParsed.Host == "" || (uParsed.Scheme != "https" && !(uParsed.Scheme == "http" && isLoopback)) {
			writeErr(w, http.StatusBadRequest, "INVALID_URL", "请填写有效的 HTTPS .tar.gz 下载 URL（仅本机回环地址允许 HTTP）")
			return
		}
	} else if mode == "pkg" && len(req.Packages) == 0 {
		writeErr(w, http.StatusBadRequest, "EMPTY_PACKAGES", "未指定待安装的软件包")
		return
	} else if mode != "adoptium" && mode != "tarball" && mode != "pkg" {
		writeErr(w, http.StatusBadRequest, "INVALID_MODE", "mode 仅支持 adoptium / tarball / pkg")
		return
	}

	actor, ip := m.actorIP(r)
	taskName := fmt.Sprintf("runtime.install.%s.%s", lang, mode)
	tRec, err := m.tasks.Submit(r.Context(), taskName, "pkg", actor, func(ctx context.Context, logOut io.Writer, setProgress func(int)) error {
		setProgress(15)
		var (
			installed *store.LanguageRuntime
			instErr   error
		)
		switch mode {
		case "adoptium":
			installed, instErr = InstallAdoptiumJDK(ctx, m.plat, m.cfg, m.store, req.FeatureVersion, req.ImageType, m.adoptiumAPIBase(), logOut)
		case "tarball":
			randHex, _ := security.RandomToken(4)
			rtID := fmt.Sprintf("tar-%s-%s", lang, strings.ToLower(randHex[:6]))
			disp := strings.TrimSpace(req.Name)
			if disp == "" {
				disp = fmt.Sprintf("Custom %s Archive", strings.ToUpper(lang))
			}
			destDir := filepath.Join(ManagedRuntimesBaseDir(m.cfg), lang, rtID)
			installed, instErr = DownloadAndInstallRuntimeTarball(
				ctx, m.store, rtID, lang, disp, req.Version, "tarball",
				strings.TrimSpace(req.URL), strings.TrimSpace(req.SHA256), destDir, logOut,
			)
		case "pkg":
			installed, instErr = InstallOSPackageRuntime(ctx, m.plat, m.store, lang, strings.TrimSpace(req.Version), req.Packages, logOut)
		}
		if instErr != nil {
			_ = m.store.WriteAudit(ctx, actor, ip, "runtime.install", lang+":"+mode, "failed", instErr.Error())
			return instErr
		}
		setProgress(90)
		_ = SyncAllAppServices(ctx, m.plat, m.cfg, m.store)
		_ = m.store.WriteAudit(ctx, actor, ip, "runtime.install", installed.ID, "success", installed.BinaryPath)
		return nil
	})
	if err != nil {
		writeErr(w, http.StatusInternalServerError, "TASK_SUBMIT_FAILED", err.Error())
		return
	}
	writeJSON(w, http.StatusAccepted, map[string]any{"task_id": tRec.ID})
}

func (m *Module) handleRegisterCustomRuntime(w http.ResponseWriter, r *http.Request) {
	var req struct {
		Lang string `json:"lang"`
		Name string `json:"name"`
		Path string `json:"path"`
	}
	if err := json.NewDecoder(http.MaxBytesReader(w, r.Body, 32*1024)).Decode(&req); err != nil {
		writeErr(w, http.StatusBadRequest, "INVALID_JSON", "请求格式无效")
		return
	}
	rec, err := RegisterCustomRuntimePath(r.Context(), m.store, req.Lang, req.Name, req.Path)
	if err != nil {
		writeErr(w, http.StatusBadRequest, "INVALID_RUNTIME_PATH", err.Error())
		return
	}
	m.audit(r, "runtime.register_custom", rec.ID, "success", rec.BinaryPath)
	writeJSON(w, http.StatusCreated, map[string]any{"item": rec})
}

func (m *Module) handleDeleteRuntime(w http.ResponseWriter, r *http.Request) {
	id := strings.TrimSpace(r.PathValue("id"))
	if id == "" {
		writeErr(w, http.StatusBadRequest, "INVALID_ID", "无效运行环境 ID")
		return
	}
	if err := RemoveLanguageRuntime(r.Context(), m.plat, m.cfg, m.store, id, io.Discard); err != nil {
		if strings.HasPrefix(err.Error(), "RUNTIME_IN_USE:") {
			writeErr(w, http.StatusConflict, "RUNTIME_IN_USE", strings.TrimSpace(strings.TrimPrefix(err.Error(), "RUNTIME_IN_USE:")))
			return
		}
		writeErr(w, http.StatusBadRequest, "DELETE_RUNTIME_FAILED", err.Error())
		return
	}
	m.audit(r, "runtime.delete", id, "success", "")
	writeJSON(w, http.StatusOK, map[string]any{"deleted": true})
}

func (m *Module) handleSiteAppAction(w http.ResponseWriter, r *http.Request) {
	id, err := strconv.ParseInt(r.PathValue("id"), 10, 64)
	if err != nil {
		writeErr(w, http.StatusBadRequest, "INVALID_ID", "无效网站 ID")
		return
	}
	action := strings.ToLower(strings.TrimSpace(r.PathValue("action")))
	site, err := m.store.GetSite(r.Context(), id)
	if err != nil {
		writeErr(w, http.StatusNotFound, "SITE_NOT_FOUND", "网站不存在")
		return
	}
	if site.SiteType != "java" && site.SiteType != "python" {
		writeErr(w, http.StatusBadRequest, "NOT_APP_SITE", "仅 Java / Python 应用网站包含独立守护服务")
		return
	}

	unitName := ServiceUnitName(site.ID)
	spec, _, specErr := BuildAppServiceSpecWithStore(r.Context(), m.plat, m.cfg, m.store, *site)
	if specErr != nil {
		writeErr(w, http.StatusBadRequest, "INVALID_APP_SPEC", specErr.Error())
		return
	}

	if action == "status" {
		st, _ := m.plat.Service().Status(unitName)
		venvReady := false
		if site.SiteType == "python" {
			venvReady = IsPythonVenvReady(site.RootDir)
		}
		writeJSON(w, http.StatusOK, map[string]any{
			"unit":       unitName,
			"running":    st.Running,
			"enabled":    st.Enabled,
			"summary":    st.Summary,
			"binary":     spec.Binary,
			"venv_ready": venvReady,
		})
		return
	}

	if action != "start" && action != "stop" && action != "restart" {
		writeErr(w, http.StatusBadRequest, "INVALID_ACTION", "action 仅支持 start / stop / restart / status")
		return
	}

	if err := SyncAllAppServices(r.Context(), m.plat, m.cfg, m.store); err != nil {
		writeErr(w, http.StatusBadRequest, "SYNC_SERVICE_FAILED", err.Error())
		return
	}

	if os.Geteuid() == 0 && m.plat.Service().Name() != "none" {
		var opErr error
		switch action {
		case "start":
			opErr = m.plat.Service().Start(unitName)
		case "stop":
			opErr = m.plat.Service().Stop(unitName)
		case "restart":
			opErr = m.plat.Service().Restart(unitName)
		}
		if opErr != nil {
			m.audit(r, "site.app."+action, site.Name, "failed", opErr.Error())
			writeErr(w, http.StatusBadRequest, "SERVICE_ACTION_FAILED", fmt.Sprintf("执行 %s 失败: %v", action, opErr))
			return
		}
	}

	m.audit(r, "site.app."+action, site.Name, "success", unitName)
	writeJSON(w, http.StatusOK, map[string]any{
		"ok":     true,
		"unit":   unitName,
		"action": action,
	})
}

func (m *Module) handleSiteAppLogs(w http.ResponseWriter, r *http.Request) {
	id, err := strconv.ParseInt(r.PathValue("id"), 10, 64)
	if err != nil {
		writeErr(w, http.StatusBadRequest, "INVALID_ID", "无效网站 ID")
		return
	}
	site, err := m.store.GetSite(r.Context(), id)
	if err != nil {
		writeErr(w, http.StatusNotFound, "SITE_NOT_FOUND", "网站不存在")
		return
	}
	if site.SiteType != "java" && site.SiteType != "python" {
		writeErr(w, http.StatusBadRequest, "NOT_APP_SITE", "仅 Java / Python 应用网站支持查看守护进程日志")
		return
	}
	lines, _ := strconv.Atoi(r.URL.Query().Get("lines"))
	content := ReadAppLogs(m.plat, m.cfg, site.ID, lines)
	writeJSON(w, http.StatusOK, map[string]any{
		"unit":     ServiceUnitName(site.ID),
		"log_path": AppLogPath(m.cfg, site.ID),
		"content":  content,
	})
}

func (m *Module) handleBuildPythonVenv(w http.ResponseWriter, r *http.Request) {
	id, err := strconv.ParseInt(r.PathValue("id"), 10, 64)
	if err != nil {
		writeErr(w, http.StatusBadRequest, "INVALID_ID", "无效网站 ID")
		return
	}
	site, err := m.store.GetSite(r.Context(), id)
	if err != nil {
		writeErr(w, http.StatusNotFound, "SITE_NOT_FOUND", "网站不存在")
		return
	}
	if site.SiteType != "python" {
		writeErr(w, http.StatusBadRequest, "NOT_PYTHON_SITE", "仅 Python 网站支持构建 .venv 虚拟环境")
		return
	}
	taskID, err := m.submitPythonVenvTask(r, *site)
	if err != nil {
		writeErr(w, http.StatusInternalServerError, "TASK_SUBMIT_FAILED", err.Error())
		return
	}
	writeJSON(w, http.StatusAccepted, map[string]any{"task_id": taskID})
}

func (m *Module) handleInstallPythonPackages(w http.ResponseWriter, r *http.Request) {
	id, err := strconv.ParseInt(r.PathValue("id"), 10, 64)
	if err != nil {
		writeErr(w, http.StatusBadRequest, "INVALID_ID", "无效网站 ID")
		return
	}
	site, err := m.store.GetSite(r.Context(), id)
	if err != nil {
		writeErr(w, http.StatusNotFound, "SITE_NOT_FOUND", "网站不存在")
		return
	}
	if site.SiteType != "python" {
		writeErr(w, http.StatusBadRequest, "NOT_PYTHON_SITE", "仅 Python 网站支持安装虚拟环境依赖包")
		return
	}
	var req struct {
		Packages string `json:"packages"`
	}
	if err := json.NewDecoder(io.LimitReader(r.Body, 16*1024)).Decode(&req); err != nil {
		writeErr(w, http.StatusBadRequest, "INVALID_JSON", "无效 JSON 请求体")
		return
	}
	pkgs, err := ParseSafePipPackages(req.Packages)
	if err != nil {
		writeErr(w, http.StatusBadRequest, "INVALID_PACKAGES", err.Error())
		return
	}
	actor, ip := m.actorIP(r)
	tRec, err := m.tasks.Submit(r.Context(), fmt.Sprintf("site.python.pip.%d", site.ID), "pkg", actor, func(ctx context.Context, logOut io.Writer, setProgress func(int)) error {
		setProgress(15)
		activeEng, _ := m.store.GetActiveWebServer(ctx)
		if err := InstallPythonPackages(ctx, m.runner, m.plat, m.store, *site, activeEng, pkgs, logOut); err != nil {
			_ = m.store.WriteAudit(ctx, actor, ip, "site.python.pip", site.Name, "failed", err.Error())
			return err
		}
		setProgress(90)
		_ = m.store.WriteAudit(ctx, actor, ip, "site.python.pip", site.Name, "success", strings.Join(pkgs, " "))
		return nil
	})
	if err != nil {
		writeErr(w, http.StatusInternalServerError, "TASK_SUBMIT_FAILED", err.Error())
		return
	}
	writeJSON(w, http.StatusAccepted, map[string]any{"task_id": tRec.ID, "packages": pkgs})
}

func (m *Module) submitPythonVenvTask(r *http.Request, site store.Site) (string, error) {
	actor, ip := m.actorIP(r)
	tRec, err := m.tasks.Submit(r.Context(), fmt.Sprintf("site.python.venv.%d", site.ID), "pkg", actor, func(ctx context.Context, logOut io.Writer, setProgress func(int)) error {
		setProgress(15)
		activeEng, _ := m.store.GetActiveWebServer(ctx)
		if err := BuildPythonVenv(ctx, m.runner, m.plat, m.store, site, activeEng, logOut); err != nil {
			_ = m.store.WriteAudit(ctx, actor, ip, "site.python.venv", site.Name, "failed", err.Error())
			return err
		}
		setProgress(85)
		if err := SyncAllAppServices(ctx, m.plat, m.cfg, m.store); err != nil {
			return err
		}
		_ = m.store.WriteAudit(ctx, actor, ip, "site.python.venv", site.Name, "success", site.RootDir)
		return nil
	})
	if err != nil {
		return "", err
	}
	return tRec.ID, nil
}

func writePythonStarterIfEmpty(rootDir, runtimeMode, entry, primaryDomain string) {
	entries, err := os.ReadDir(rootDir)
	if err != nil || len(entries) > 0 {
		return
	}
	mode := strings.ToLower(strings.TrimSpace(runtimeMode))
	switch mode {
	case "gunicorn":
		mod, _, _ := strings.Cut(entry, ":")
		if mod == "" || strings.Contains(mod, "/") {
			mod = "app"
		}
		wsgiSample := fmt.Sprintf(`def app(environ, start_response):
    body = "<h1>%s (Python WSGI) 已就绪</h1><p>Powered by ZeroPanel</p>".encode("utf-8")
    start_response("200 OK", [("Content-Type", "text/html; charset=utf-8"), ("Content-Length", str(len(body)))])
    return [body]
`, primaryDomain)
		_ = os.WriteFile(filepath.Join(rootDir, mod+".py"), []byte(wsgiSample), 0o640)
	case "python":
		scriptName := filepath.Base(entry)
		if !strings.HasSuffix(scriptName, ".py") {
			scriptName = "app.py"
		}
		pySample := fmt.Sprintf(`import os
from http.server import BaseHTTPRequestHandler, HTTPServer


class Handler(BaseHTTPRequestHandler):
    def do_GET(self):
        body = "<h1>%s (Python) 已就绪</h1><p>Powered by ZeroPanel</p>".encode("utf-8")
        self.send_response(200)
        self.send_header("Content-Type", "text/html; charset=utf-8")
        self.end_headers()
        self.wfile.write(body)


if __name__ == "__main__":
    port = int(os.environ.get("PORT", "8000"))
    HTTPServer(("127.0.0.1", port), Handler).serve_forever()
`, primaryDomain)
		_ = os.WriteFile(filepath.Join(rootDir, scriptName), []byte(pySample), 0o640)
	default:
		mod, _, _ := strings.Cut(entry, ":")
		if mod == "" || strings.Contains(mod, "/") {
			mod = "main"
		}
		asgiSample := fmt.Sprintf(`async def app(scope, receive, send):
    if scope["type"] != "http":
        return
    body = "<h1>%s (Python ASGI) 已就绪</h1><p>Powered by ZeroPanel</p>".encode("utf-8")
    await send({
        "type": "http.response.start",
        "status": 200,
        "headers": [(b"content-type", b"text/html; charset=utf-8")],
    })
    await send({"type": "http.response.body", "body": body})
`, primaryDomain)
		_ = os.WriteFile(filepath.Join(rootDir, mod+".py"), []byte(asgiSample), 0o640)
	}
}

func cleanRelDirs(in []string) []string {
	var out []string
	seen := make(map[string]bool)
	for _, raw := range in {
		for _, tok := range strings.FieldsFunc(raw, func(r rune) bool {
			return r == ',' || r == '\n' || r == ';'
		}) {
			c := strings.Trim(filepath.Clean("/"+strings.TrimSpace(tok)), "/")
			if c != "" && c != "." && !seen[c] {
				seen[c] = true
				out = append(out, c)
			}
		}
	}
	return out
}

func cleanSiteDomains(in []string) []string {
	seen := make(map[string]bool)
	var out []string
	for _, raw := range in {
		for _, tok := range strings.FieldsFunc(raw, func(r rune) bool {
			return r == ',' || r == '\n' || r == ';' || r == ' '
		}) {
			d := strings.ToLower(strings.TrimSpace(tok))
			if d != "" && !seen[d] {
				seen[d] = true
				out = append(out, d)
			}
		}
	}
	return out
}

func (m *Module) actorIP(r *http.Request) (string, string) {
	if claims, ok := ipc.ClaimsFromContext(r.Context()); ok {
		return claims.Username, claims.ClientIP
	}
	return "admin", "127.0.0.1"
}

func (m *Module) audit(r *http.Request, action, target, result, detail string) {
	if m.store == nil {
		return
	}
	actor, ip := m.actorIP(r)
	_ = m.store.WriteAudit(r.Context(), actor, ip, action, target, result, detail)
}

func writeJSON(w http.ResponseWriter, status int, payload any) {
	w.Header().Set("Content-Type", "application/json; charset=utf-8")
	w.WriteHeader(status)
	_ = json.NewEncoder(w).Encode(payload)
}

func writeErr(w http.ResponseWriter, status int, code, message string) {
	writeJSON(w, status, map[string]any{
		"error": map[string]any{
			"code":    code,
			"message": message,
			"detail":  map[string]any{},
		},
	})
}
