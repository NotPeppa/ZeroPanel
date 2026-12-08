package appstore

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"os"
	osexec "os/exec"
	"path/filepath"
	"strings"

	"github.com/NotPeppa/ZeroPanel/internal/config"
	"github.com/NotPeppa/ZeroPanel/internal/ipc"
	"github.com/NotPeppa/ZeroPanel/internal/module/ecs"
	"github.com/NotPeppa/ZeroPanel/internal/module/fail2ban"
	"github.com/NotPeppa/ZeroPanel/internal/module/ftp"
	"github.com/NotPeppa/ZeroPanel/internal/module/netopt"
	phpMod "github.com/NotPeppa/ZeroPanel/internal/module/php"
	"github.com/NotPeppa/ZeroPanel/internal/recipe"
	"github.com/NotPeppa/ZeroPanel/internal/security"
	"github.com/NotPeppa/ZeroPanel/internal/store"
	"github.com/NotPeppa/ZeroPanel/internal/system"
	sysExec "github.com/NotPeppa/ZeroPanel/internal/system/exec"
	"github.com/NotPeppa/ZeroPanel/internal/system/repo"
	"github.com/NotPeppa/ZeroPanel/internal/task"
)

type Module struct {
	plat     system.Platform
	cfg      *config.Config
	store    *store.Store
	sealBox  *security.SealBox
	tasks    *task.Manager
	executor *recipe.Executor
}

func New(plat system.Platform, cfg *config.Config, st *store.Store, sealBox *security.SealBox, tasks *task.Manager, runner *sysExec.Runner) *Module {
	execEngine := recipe.NewExecutor(plat, cfg, st, sealBox, runner, recipe.InstallHooks{})
	return &Module{
		plat:     plat,
		cfg:      cfg,
		store:    st,
		sealBox:  sealBox,
		tasks:    tasks,
		executor: execEngine,
	}
}

func (m *Module) ID() string                                { return "appstore" }
func (m *Module) Name() string                              { return "应用商店与配方引擎" }
func (m *Module) Available(p system.Platform) (bool, string) { return true, "" }
func (m *Module) Start(ctx context.Context) error           { return nil }
func (m *Module) Stop(ctx context.Context) error            { return nil }

func (m *Module) Register(mux *http.ServeMux) {
	mux.HandleFunc("GET /api/v1/nodes/{node}/plugins/summary", m.handlePluginsSummary)
	mux.HandleFunc("GET /api/v1/nodes/{node}/apps", m.handleListApps)
	mux.HandleFunc("POST /api/v1/nodes/{node}/apps/recipes/import", m.handleImportRecipe)
	mux.HandleFunc("GET /api/v1/nodes/{node}/apps/{id}/secrets", m.handleRevealSecrets)
	mux.HandleFunc("POST /api/v1/nodes/{node}/apps/{id}/install", m.handleInstallApp)
	mux.HandleFunc("PUT /api/v1/nodes/{node}/apps/{id}/config", m.handleUpdateAppConfig)
	mux.HandleFunc("POST /api/v1/nodes/{node}/apps/{id}/service/{action}", m.handleServiceAction)
	mux.HandleFunc("DELETE /api/v1/nodes/{node}/apps/{id}", m.handleUninstallApp)
}

func (m *Module) checkDevOverlay(ctx context.Context, key string, realInstalled bool) bool {
	if os.Geteuid() != 0 && m.store != nil {
		if v, err := m.store.GetSetting(ctx, key); err == nil {
			return v == "1"
		}
	}
	return realInstalled
}

// handlePluginsSummary returns a fast single-request snapshot of installed workload/security plugins
// to drive Dynamic Sidebar Lighting (Scheme A) and the unified Plugin Store.
func (m *Module) handlePluginsSummary(w http.ResponseWriter, r *http.Request) {
	ctx := r.Context()

	_, ngErr := osexec.LookPath("nginx")
	_, cdErr := osexec.LookPath("caddy")
	_, cdLocalErr := os.Stat("/usr/local/bin/caddy")
	nginxInst := m.checkDevOverlay(ctx, "dev_plugin_nginx", ngErr == nil)
	caddyInst := m.checkDevOverlay(ctx, "dev_plugin_caddy", cdErr == nil || cdLocalErr == nil)

	sites, _ := m.store.ListSites(ctx)
	certs, _ := m.store.ListCertificates(ctx)
	websitesReady := nginxInst || caddyInst || len(sites) > 0 || len(certs) > 0

	// PHP versions
	var phpVersions []string
	phpSeen := make(map[string]bool)
	if rts, err := m.store.ListPHPRuntimes(ctx); err == nil {
		for _, rt := range rts {
			if rt.Installed {
				phpSeen[rt.Version] = true
				phpVersions = append(phpVersions, rt.Version)
			}
		}
	}
	if os.Geteuid() == 0 {
		info := m.plat.Info()
		for _, ver := range phpMod.SupportedSeries {
			if phpSeen[ver] {
				continue
			}
			layout := phpMod.ResolveLayout(info, ver, m.cfg.Paths.DataDir, "all", nil)
			if len(layout.BasePackages) > 0 {
				if ok, _, _ := m.plat.Pkg().IsInstalled(layout.BasePackages[0]); ok {
					phpSeen[ver] = true
					phpVersions = append(phpVersions, ver)
				}
			}
		}
	}
	if phpVersions == nil {
		phpVersions = []string{}
	}

	// Database & recipe apps
	var installedApps []string
	dbInstalled := false
	if apps, err := m.store.ListApps(ctx); err == nil {
		for _, a := range apps {
			installedApps = append(installedApps, a.ID)
			switch a.ID {
			case "mysql", "mariadb", "postgresql", "redis":
				dbInstalled = true
			}
		}
	}
	if !dbInstalled && os.Geteuid() == 0 {
		for _, bin := range []string{"mysqld", "mariadbd", "postgres", "redis-server"} {
			if _, err := osexec.LookPath(bin); err == nil {
				dbInstalled = true
				break
			}
		}
	}
	if dbs, err := m.store.ListDatabases(ctx, ""); err == nil && len(dbs) > 0 {
		dbInstalled = true
	}
	if installedApps == nil {
		installedApps = []string{}
	}

	// Docker
	_, dockerBinErr := osexec.LookPath("docker")
	_, dockerSockErr := os.Stat("/var/run/docker.sock")
	dockerInst := m.checkDevOverlay(ctx, "dev_plugin_docker", dockerBinErr == nil || dockerSockErr == nil)

	// Fail2ban, FTP & ECS Benchmark
	f2bInst := fail2ban.IsInstalled(ctx, m.plat, m.store)
	ftpInst := ftp.IsInstalled(ctx, m.plat, m.store)
	ecsInst := m.checkDevOverlay(ctx, "dev_plugin_ecs", ecs.IsInstalled(m.cfg))
	netoptInst := netopt.IsInstalled(ctx, m.cfg, m.store)

	writeJSON(w, http.StatusOK, map[string]any{
		"websites_ready":         websitesReady,
		"nginx_installed":        nginxInst,
		"caddy_installed":        caddyInst,
		"php_installed":          len(phpVersions) > 0,
		"php_installed_versions": phpVersions,
		"database_installed":     dbInstalled,
		"installed_apps":         installedApps,
		"docker_installed":       dockerInst,
		"fail2ban_installed":     f2bInst,
		"ftp_installed":          ftpInst,
		"ecs_installed":          ecsInst,
		"netopt_installed":       netoptInst,
	})
}

type AppCatalogView struct {
	ID                string             `json:"id"`
	Name              string             `json:"name"`
	Version           string             `json:"version"`
	Category          string             `json:"category"`
	Description       string             `json:"description"`
	Supported         bool               `json:"supported"`
	UnsupportedReason string             `json:"unsupported_reason,omitempty"`
	Params            []recipe.ParamSpec `json:"params"`
	KeepDataByDefault bool               `json:"keep_data_by_default"`
	Installed         bool               `json:"installed"`
	Running           bool               `json:"running"`
	ServiceName       string             `json:"service_name"`
	ConfigPath        string             `json:"config_path"`
	CurrentParams     map[string]string  `json:"current_params"`
}

func (m *Module) handleListApps(w http.ResponseWriter, r *http.Request) {
	ctx := r.Context()
	policy, _ := m.store.GetSetting(ctx, "repo_policy")
	if policy == "" {
		policy = "all"
	}

	catalog, err := recipe.LoadCatalog(m.cfg.Paths.DataDir)
	if err != nil {
		writeErr(w, http.StatusInternalServerError, "RECIPE_LOAD_ERROR", err.Error(), nil)
		return
	}
	installedList, _ := m.store.ListApps(ctx)
	instMap := make(map[string]store.AppRecord, len(installedList))
	for _, a := range installedList {
		instMap[a.ID] = a
	}

	info := m.plat.Info()
	out := make([]AppCatalogView, 0, len(catalog))
	for _, rec := range catalog {
		matchedSrc, reason := rec.MatchSource(info, policy)
		supported := matchedSrc != nil

		inst, isInst := instMap[rec.ID]
		svcName := ""
		confPath := ""
		if matchedSrc != nil {
			svcName = matchedSrc.Service
			confPath = matchedSrc.ConfigPath
		}
		curParams := map[string]string{}
		running := false

		effVersion := rec.Version
		if isInst {
			svcName = inst.ServiceName
			confPath = inst.ConfigPath
			curParams = inst.Params
			if inst.RecipeVersion != "" {
				effVersion = inst.RecipeVersion
			}
			if os.Geteuid() == 0 && svcName != "" {
				if st, err := m.plat.Service().Status(svcName); err == nil {
					running = st.Running
				}
			} else {
				running = true
			}
		}

		effParams := rec.Params
		if policy == "distro_only" && !isInst {
			if defaultSrc, _ := rec.MatchSourceWithParams(info, policy, nil); defaultSrc == nil && supported {
				cloned := make([]recipe.ParamSpec, len(rec.Params))
				copy(cloned, rec.Params)
				for i := range cloned {
					if cloned[i].Key == "db_version" {
						for _, opt := range cloned[i].Options {
							if opt.Value == "distro" {
								cloned[i].Default = "distro"
								break
							}
						}
					}
				}
				effParams = cloned
			}
		}

		out = append(out, AppCatalogView{
			ID:                rec.ID,
			Name:              rec.Name,
			Version:           effVersion,
			Category:          rec.Category,
			Description:       rec.Description,
			Supported:         supported,
			UnsupportedReason: reason,
			Params:            effParams,
			KeepDataByDefault: rec.Uninstall.KeepDataByDefault,
			Installed:         isInst,
			Running:           running,
			ServiceName:       svcName,
			ConfigPath:        confPath,
			CurrentParams:     curParams,
		})
	}
	writeJSON(w, http.StatusOK, map[string]any{"items": out})
}

func (m *Module) handleInstallApp(w http.ResponseWriter, r *http.Request) {
	ctx := r.Context()
	appID := strings.ToLower(strings.TrimSpace(r.PathValue("id")))
	recSpec, err := recipe.GetRecipe(m.cfg.Paths.DataDir, appID)
	if err != nil {
		writeErr(w, http.StatusNotFound, "RECIPE_NOT_FOUND", err.Error(), nil)
		return
	}

	var req struct {
		Params      map[string]string `json:"params"`
		AcceptRepos []string          `json:"accept_repos"`
	}
	_ = json.NewDecoder(http.MaxBytesReader(w, r.Body, 32768)).Decode(&req)

	policy, _ := m.store.GetSetting(ctx, "repo_policy")
	if policy == "" {
		policy = "all"
	}
	matchedSrc, reason := recSpec.MatchSourceWithParams(m.plat.Info(), policy, req.Params)
	if matchedSrc == nil {
		writeErr(w, http.StatusBadRequest, "APP_PLATFORM_UNSUPPORTED", reason, nil)
		return
	}

	actor, ip := m.actorIP(r)
	for _, repoID := range matchedSrc.Repos {
		if _, err := repo.VerifyRepoAllowed(ctx, m.store, actor, ip, repoID, req.AcceptRepos); err != nil {
			var consentErr *repo.ConsentRequiredError
			if errors.As(err, &consentErr) {
				writeErr(w, http.StatusConflict, "REPO_CONSENT_REQUIRED", consentErr.Error(), map[string]any{
					"repo":           consentErr.Repo,
					"required_repos": matchedSrc.Repos,
				})
				return
			}
			writeErr(w, http.StatusForbidden, "REPO_POLICY_BLOCKED", err.Error(), nil)
			return
		}
	}

	tRec, err := m.tasks.Submit(ctx, "app.install."+appID, "pkg", actor, func(bgCtx context.Context, logOut io.Writer, setProgress func(int)) error {
		_, err := m.executor.Install(bgCtx, recSpec, req.Params, policy, logOut, setProgress)
		if err != nil {
			_ = m.store.WriteAudit(bgCtx, actor, ip, "app.install", appID, "failed", err.Error())
			return err
		}
		_ = m.store.WriteAudit(bgCtx, actor, ip, "app.install", appID, "success", "")
		return nil
	})
	if err != nil {
		writeErr(w, http.StatusInternalServerError, "TASK_SUBMIT_FAILED", err.Error(), nil)
		return
	}
	writeJSON(w, http.StatusAccepted, map[string]any{"task_id": tRec.ID})
}

func (m *Module) handleRevealSecrets(w http.ResponseWriter, r *http.Request) {
	ctx := r.Context()
	appID := strings.ToLower(strings.TrimSpace(r.PathValue("id")))
	inst, err := m.store.GetApp(ctx, appID)
	if err != nil {
		writeErr(w, http.StatusNotFound, "APP_NOT_INSTALLED", "该应用尚未安装", nil)
		return
	}
	secMap, err := m.executor.DecryptSecrets(inst)
	if err != nil {
		writeErr(w, http.StatusInternalServerError, "DECRYPT_FAILED", err.Error(), nil)
		return
	}
	actor, ip := m.actorIP(r)
	_ = m.store.WriteAudit(ctx, actor, ip, "app.reveal_secrets", appID, "success", "")
	writeJSON(w, http.StatusOK, map[string]any{"secrets": secMap})
}

func (m *Module) handleUpdateAppConfig(w http.ResponseWriter, r *http.Request) {
	ctx := r.Context()
	appID := strings.ToLower(strings.TrimSpace(r.PathValue("id")))
	inst, err := m.store.GetApp(ctx, appID)
	if err != nil {
		writeErr(w, http.StatusNotFound, "APP_NOT_INSTALLED", "该应用尚未安装", nil)
		return
	}
	recSpec, err := recipe.GetRecipe(m.cfg.Paths.DataDir, appID)
	if err != nil {
		writeErr(w, http.StatusNotFound, "RECIPE_NOT_FOUND", err.Error(), nil)
		return
	}

	var req struct {
		Params map[string]string `json:"params"`
	}
	if err := json.NewDecoder(http.MaxBytesReader(w, r.Body, 32768)).Decode(&req); err != nil {
		writeErr(w, http.StatusBadRequest, "INVALID_JSON", "请求格式无效", nil)
		return
	}
	if err := m.executor.UpdateConfig(ctx, recSpec, inst, req.Params); err != nil {
		writeErr(w, http.StatusBadRequest, "UPDATE_CONFIG_FAILED", err.Error(), nil)
		return
	}
	actor, ip := m.actorIP(r)
	_ = m.store.WriteAudit(ctx, actor, ip, "app.update_config", appID, "success", "")
	writeJSON(w, http.StatusOK, map[string]any{"updated": true})
}

func (m *Module) handleServiceAction(w http.ResponseWriter, r *http.Request) {
	ctx := r.Context()
	appID := strings.ToLower(strings.TrimSpace(r.PathValue("id")))
	action := strings.ToLower(strings.TrimSpace(r.PathValue("action")))
	inst, err := m.store.GetApp(ctx, appID)
	if err != nil {
		writeErr(w, http.StatusNotFound, "APP_NOT_INSTALLED", "该应用尚未安装", nil)
		return
	}

	if os.Geteuid() == 0 && inst.ServiceName != "" {
		var svcErr error
		switch action {
		case "start":
			svcErr = m.plat.Service().Start(inst.ServiceName)
		case "stop":
			svcErr = m.plat.Service().Stop(inst.ServiceName)
		case "restart":
			svcErr = m.plat.Service().Restart(inst.ServiceName)
		case "reload":
			svcErr = m.plat.Service().Reload(inst.ServiceName)
		default:
			writeErr(w, http.StatusBadRequest, "INVALID_ACTION", "不支持的服务动作", nil)
			return
		}
		if svcErr != nil {
			writeErr(w, http.StatusBadRequest, "SERVICE_ACTION_FAILED", svcErr.Error(), nil)
			return
		}
	}
	actor, ip := m.actorIP(r)
	_ = m.store.WriteAudit(ctx, actor, ip, "app.service."+action, appID, "success", "")
	writeJSON(w, http.StatusOK, map[string]any{"ok": true})
}

func (m *Module) handleUninstallApp(w http.ResponseWriter, r *http.Request) {
	ctx := r.Context()
	appID := strings.ToLower(strings.TrimSpace(r.PathValue("id")))
	inst, err := m.store.GetApp(ctx, appID)
	if err != nil {
		writeErr(w, http.StatusNotFound, "APP_NOT_INSTALLED", "该应用尚未安装", nil)
		return
	}

	// Guard: prevent accidentally uninstalling a DB engine that still has managed databases unless ?force=true
	if (appID == "mariadb" || appID == "mysql" || appID == "postgresql") && r.URL.Query().Get("force") != "true" {
		if dbs, err := m.store.ListDatabases(ctx, appID); err == nil && len(dbs) > 0 {
			writeErr(w, http.StatusConflict, "APP_HAS_DATABASES",
				fmt.Sprintf("当前 %s 实例下仍有 %d 个受管数据库，请先处理数据库或显式确认强制卸载", inst.Name, len(dbs)), nil)
			return
		}
	}

	purgeData := r.URL.Query().Get("purge_data") == "true"
	actor, ip := m.actorIP(r)

	tRec, err := m.tasks.Submit(ctx, "app.uninstall."+appID, "pkg", actor, func(bgCtx context.Context, logOut io.Writer, setProgress func(int)) error {
		setProgress(35)
		if err := m.executor.Uninstall(bgCtx, inst, purgeData, logOut); err != nil {
			_ = m.store.WriteAudit(bgCtx, actor, ip, "app.uninstall", appID, "failed", err.Error())
			return err
		}
		_ = m.store.WriteAudit(bgCtx, actor, ip, "app.uninstall", appID, "success", fmt.Sprintf("purge_data=%v", purgeData))
		return nil
	})
	if err != nil {
		writeErr(w, http.StatusInternalServerError, "TASK_SUBMIT_FAILED", err.Error(), nil)
		return
	}
	writeJSON(w, http.StatusAccepted, map[string]any{"task_id": tRec.ID})
}

func (m *Module) handleImportRecipe(w http.ResponseWriter, r *http.Request) {
	var req struct {
		RecipeYAML      string `json:"recipe_yaml"`
		TemplateContent string `json:"template_content"`
	}
	if err := json.NewDecoder(http.MaxBytesReader(w, r.Body, 256*1024)).Decode(&req); err != nil {
		writeErr(w, http.StatusBadRequest, "INVALID_JSON", "请求格式无效", nil)
		return
	}
	parsed, err := recipe.ParseRecipe([]byte(req.RecipeYAML))
	if err != nil {
		writeErr(w, http.StatusBadRequest, "INVALID_RECIPE", err.Error(), nil)
		return
	}

	recipesDir := filepath.Join(m.cfg.Paths.DataDir, "recipes")
	if err := os.MkdirAll(recipesDir, 0o700); err != nil {
		writeErr(w, http.StatusInternalServerError, "MKDIR_FAILED", err.Error(), nil)
		return
	}
	if req.TemplateContent != "" && parsed.Config.Template != "" {
		tmplDir := filepath.Join(recipesDir, "templates")
		_ = os.MkdirAll(tmplDir, 0o700)
		tmplFile := filepath.Join(tmplDir, filepath.Base(parsed.Config.Template))
		if err := os.WriteFile(tmplFile, []byte(req.TemplateContent), 0o600); err != nil {
			writeErr(w, http.StatusInternalServerError, "WRITE_TEMPLATE_FAILED", err.Error(), nil)
			return
		}
	}
	yamlPath := filepath.Join(recipesDir, parsed.ID+".yaml")
	if err := os.WriteFile(yamlPath, []byte(req.RecipeYAML), 0o600); err != nil {
		writeErr(w, http.StatusInternalServerError, "WRITE_RECIPE_FAILED", err.Error(), nil)
		return
	}

	actor, ip := m.actorIP(r)
	_ = m.store.WriteAudit(r.Context(), actor, ip, "app.import_recipe", parsed.ID, "success", parsed.Version)
	writeJSON(w, http.StatusCreated, map[string]any{"id": parsed.ID, "name": parsed.Name})
}

func (m *Module) actorIP(r *http.Request) (string, string) {
	if claims, ok := ipc.ClaimsFromContext(r.Context()); ok {
		return claims.Username, claims.ClientIP
	}
	return "admin", "127.0.0.1"
}

func writeJSON(w http.ResponseWriter, status int, payload any) {
	w.Header().Set("Content-Type", "application/json; charset=utf-8")
	w.WriteHeader(status)
	_ = json.NewEncoder(w).Encode(payload)
}

func writeErr(w http.ResponseWriter, status int, code, message string, detail map[string]any) {
	if detail == nil {
		detail = map[string]any{}
	}
	writeJSON(w, status, map[string]any{
		"error": map[string]any{
			"code":    code,
			"message": message,
			"detail":  detail,
		},
	})
}
