package php

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"os"
	"path/filepath"
	"slices"
	"strings"

	"github.com/NotPeppa/ZeroPanel/internal/config"
	"github.com/NotPeppa/ZeroPanel/internal/ipc"
	"github.com/NotPeppa/ZeroPanel/internal/store"
	"github.com/NotPeppa/ZeroPanel/internal/system"
	"github.com/NotPeppa/ZeroPanel/internal/system/repo"
	"github.com/NotPeppa/ZeroPanel/internal/task"
)

type Module struct {
	plat  system.Platform
	cfg   *config.Config
	store *store.Store
	tasks *task.Manager
}

func New(plat system.Platform, cfg *config.Config, st *store.Store, tasks *task.Manager) *Module {
	return &Module{
		plat:  plat,
		cfg:   cfg,
		store: st,
		tasks: tasks,
	}
}

func (m *Module) ID() string                                { return "php" }
func (m *Module) Name() string                              { return "PHP 多版本运行时" }
func (m *Module) Available(p system.Platform) (bool, string) { return true, "" }
func (m *Module) Start(ctx context.Context) error {
	return SyncAllFPMPools(ctx, m.plat, m.cfg, m.store)
}
func (m *Module) Stop(ctx context.Context) error { return nil }

func (m *Module) Register(mux *http.ServeMux) {
	mux.HandleFunc("GET /api/v1/nodes/{node}/php/versions", m.handleListVersions)
	mux.HandleFunc("POST /api/v1/nodes/{node}/php/{version}/install", m.handleInstallVersion)
	mux.HandleFunc("DELETE /api/v1/nodes/{node}/php/{version}", m.handleUninstallVersion)
	mux.HandleFunc("POST /api/v1/nodes/{node}/php/{version}/extensions", m.handleManageExtension)
	mux.HandleFunc("PUT /api/v1/nodes/{node}/php/{version}/ini", m.handleUpdateINI)
	mux.HandleFunc("POST /api/v1/nodes/{node}/php/{version}/service/{action}", m.handleServiceAction)
}

type VersionView struct {
	VersionLayout
	Installed    bool              `json:"installed"`
	Running      bool              `json:"running"`
	SiteCount    int               `json:"site_count"`
	Extensions   []string          `json:"extensions"`
	INIOverrides map[string]string `json:"ini_overrides"`
}

func (m *Module) queryAlpineAvailableFPM() map[string]bool {
	if m.plat.Info().Family != "alpine" {
		return nil
	}
	pkgs, err := m.plat.Pkg().Available("php*-fpm")
	if err != nil || len(pkgs) == 0 {
		return nil
	}
	avail := make(map[string]bool, len(pkgs))
	for _, p := range pkgs {
		avail[p.Name] = true
	}
	return avail
}

func (m *Module) handleListVersions(w http.ResponseWriter, r *http.Request) {
	ctx := r.Context()
	policy, err := m.store.GetSetting(ctx, "repo_policy")
	if err != nil || policy == "" {
		policy = "all"
	}

	dbList, _ := m.store.ListPHPRuntimes(ctx)
	dbMap := make(map[string]store.PHPRuntime, len(dbList))
	for _, rt := range dbList {
		dbMap[rt.Version] = rt
	}

	alpineAvail := m.queryAlpineAvailableFPM()
	info := m.plat.Info()

	out := make([]VersionView, 0, len(SupportedSeries))
	for _, ver := range SupportedSeries {
		layout := ResolveLayout(info, ver, m.cfg.Paths.DataDir, policy, alpineAvail)
		rt, inDB := dbMap[ver]
		installed := inDB && rt.Installed
		running := false

		if os.Geteuid() == 0 {
			if ok, _, _ := m.plat.Pkg().IsInstalled(layout.BasePackages[0]); ok {
				installed = true
			}
			if installed {
				if st, err := m.plat.Service().Status(layout.FPMService); err == nil {
					running = st.Running
				}
			}
		} else if installed {
			running = true
		}

		exts := rt.Extensions
		if exts == nil {
			exts = []string{}
		}
		iniMap := rt.INIOverrides
		if len(iniMap) == 0 {
			iniMap = DefaultINIOverrides()
		}
		siteCount, _ := m.store.CountSitesByPHPVersion(ctx, ver)

		out = append(out, VersionView{
			VersionLayout: layout,
			Installed:     installed,
			Running:       running,
			SiteCount:     siteCount,
			Extensions:    exts,
			INIOverrides:  iniMap,
		})
	}

	writeJSON(w, http.StatusOK, map[string]any{
		"family":               info.Family,
		"alpine_notice":        info.Family == "alpine",
		"repo_policy":          policy,
		"standard_extensions":  StandardExtensions,
		"items":                out,
	})
}

func (m *Module) handleInstallVersion(w http.ResponseWriter, r *http.Request) {
	ctx := r.Context()
	ver := strings.TrimSpace(r.PathValue("version"))
	if !slices.Contains(SupportedSeries, ver) {
		writeErr(w, http.StatusBadRequest, "INVALID_PHP_VERSION", fmt.Sprintf("不支持的 PHP 版本号 %q", ver), nil)
		return
	}

	var req struct {
		AcceptRepos []string `json:"accept_repos"`
	}
	_ = json.NewDecoder(r.Body).Decode(&req)

	policy, _ := m.store.GetSetting(ctx, "repo_policy")
	if policy == "" {
		policy = "all"
	}
	layout := ResolveLayout(m.plat.Info(), ver, m.cfg.Paths.DataDir, policy, m.queryAlpineAvailableFPM())
	if !layout.Supported {
		writeErr(w, http.StatusBadRequest, "PHP_VERSION_UNSUPPORTED", layout.UnsupportedReason, nil)
		return
	}

	// Enforce L3 repository consent for EPEL/Remi/Sury (§8.1.1 & §9.3)
	actor, ip := m.actorIP(r)
	for _, repoID := range layout.RequiredRepos {
		if _, err := repo.VerifyRepoAllowed(ctx, m.store, actor, ip, repoID, req.AcceptRepos); err != nil {
			var consentErr *repo.ConsentRequiredError
			if errors.As(err, &consentErr) {
				writeErr(w, http.StatusConflict, "REPO_CONSENT_REQUIRED", consentErr.Error(), map[string]any{
					"repo":           consentErr.Repo,
					"required_repos": layout.RequiredRepos,
				})
				return
			}
			if errors.Is(err, repo.ErrDistroOnlyPolicy) {
				writeErr(w, http.StatusForbidden, "REPO_POLICY_BLOCKED", err.Error(), nil)
				return
			}
			writeErr(w, http.StatusBadRequest, "REPO_CHECK_FAILED", err.Error(), nil)
			return
		}
	}

	tRec, err := m.tasks.Submit(ctx, "php.install."+ver, "pkg", actor, func(bgCtx context.Context, logOut io.Writer, setProgress func(int)) error {
		fmt.Fprintf(logOut, "Preparing to install %s (%v)...\n", layout.DisplayName, layout.BasePackages)
		setProgress(20)
		if os.Geteuid() == 0 {
			if err := m.plat.Pkg().Install(bgCtx, layout.BasePackages, logOut); err != nil {
				_ = m.store.WriteAudit(bgCtx, actor, ip, "php.install", ver, "failed", err.Error())
				return err
			}
		} else {
			fmt.Fprintf(logOut, "[dev-mode] Simulated package install for %s; initializing local FPM pool/ini directories.\n", layout.DisplayName)
		}
		setProgress(75)

		_ = os.MkdirAll(layout.PoolDir, 0o755)
		_ = os.MkdirAll(filepath.Dir(layout.INIDropIn), 0o755)
		iniMap := DefaultINIOverrides()
		if iniContent, err := RenderINIDropIn(iniMap); err == nil {
			_ = os.WriteFile(layout.INIDropIn, []byte(iniContent), 0o644)
		}

		if os.Geteuid() == 0 {
			_ = m.plat.Service().Enable(layout.FPMService)
			_ = m.plat.Service().Start(layout.FPMService)
		}

		if err := m.store.UpsertPHPRuntime(bgCtx, &store.PHPRuntime{
			Version:      ver,
			Installed:    true,
			Extensions:   []string{},
			INIOverrides: iniMap,
		}); err != nil {
			return err
		}
		_ = SyncAllFPMPools(bgCtx, m.plat, m.cfg, m.store)
		_ = m.store.WriteAudit(bgCtx, actor, ip, "php.install", ver, "success", "")
		return nil
	})
	if err != nil {
		writeErr(w, http.StatusInternalServerError, "TASK_SUBMIT_FAILED", err.Error(), nil)
		return
	}
	writeJSON(w, http.StatusAccepted, map[string]any{"task_id": tRec.ID})
}

func (m *Module) handleUninstallVersion(w http.ResponseWriter, r *http.Request) {
	ctx := r.Context()
	ver := strings.TrimSpace(r.PathValue("version"))
	inUse, err := m.store.CountSitesByPHPVersion(ctx, ver)
	if err != nil {
		writeErr(w, http.StatusInternalServerError, "DB_ERROR", err.Error(), nil)
		return
	}
	if inUse > 0 {
		writeErr(w, http.StatusConflict, "PHP_IN_USE",
			fmt.Sprintf("当前仍有 %d 个网站正在使用 PHP %s，请先切换网站的 PHP 版本后再卸载", inUse, ver), nil)
		return
	}

	layout := ResolveLayout(m.plat.Info(), ver, m.cfg.Paths.DataDir, "all", nil)
	actor, ip := m.actorIP(r)

	tRec, err := m.tasks.Submit(ctx, "php.uninstall."+ver, "pkg", actor, func(bgCtx context.Context, logOut io.Writer, setProgress func(int)) error {
		setProgress(25)
		if os.Geteuid() == 0 {
			_ = m.plat.Service().Stop(layout.FPMService)
			_ = m.plat.Service().Disable(layout.FPMService)
			if err := m.plat.Pkg().Remove(bgCtx, layout.BasePackages, logOut); err != nil {
				return err
			}
		}
		if rt, err := m.store.GetPHPRuntime(bgCtx, ver); err == nil {
			rt.Installed = false
			_ = m.store.UpsertPHPRuntime(bgCtx, rt)
		}
		_ = m.store.WriteAudit(bgCtx, actor, ip, "php.uninstall", ver, "success", "")
		return nil
	})
	if err != nil {
		writeErr(w, http.StatusInternalServerError, "TASK_SUBMIT_FAILED", err.Error(), nil)
		return
	}
	writeJSON(w, http.StatusAccepted, map[string]any{"task_id": tRec.ID})
}

func (m *Module) handleManageExtension(w http.ResponseWriter, r *http.Request) {
	ctx := r.Context()
	ver := strings.TrimSpace(r.PathValue("version"))
	var req struct {
		Extension string `json:"extension"`
		Action    string `json:"action"` // "install" | "remove"
	}
	if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
		writeErr(w, http.StatusBadRequest, "INVALID_JSON", "请求格式无效", nil)
		return
	}
	ext := strings.ToLower(strings.TrimSpace(req.Extension))
	if !slices.Contains(StandardExtensions, ext) {
		writeErr(w, http.StatusBadRequest, "UNKNOWN_EXTENSION", fmt.Sprintf("不在内置扩展映射表中的扩展 %q", ext), nil)
		return
	}
	rt, err := m.store.GetPHPRuntime(ctx, ver)
	if err != nil || !rt.Installed {
		writeErr(w, http.StatusBadRequest, "PHP_NOT_INSTALLED", fmt.Sprintf("PHP %s 尚未安装", ver), nil)
		return
	}

	pkgName := ExtensionPackage(m.plat.Info().Family, ver, ext)
	layout := ResolveLayout(m.plat.Info(), ver, m.cfg.Paths.DataDir, "all", nil)
	actor, ip := m.actorIP(r)
	isRemove := strings.EqualFold(strings.TrimSpace(req.Action), "remove")

	tRec, err := m.tasks.Submit(ctx, fmt.Sprintf("php.ext.%s.%s", ver, ext), "pkg", actor, func(bgCtx context.Context, logOut io.Writer, setProgress func(int)) error {
		setProgress(30)
		if os.Geteuid() == 0 {
			if isRemove {
				if err := m.plat.Pkg().Remove(bgCtx, []string{pkgName}, logOut); err != nil {
					return err
				}
			} else {
				if err := m.plat.Pkg().Install(bgCtx, []string{pkgName}, logOut); err != nil {
					return err
				}
			}
			_ = m.plat.Service().Reload(layout.FPMService)
		} else {
			fmt.Fprintf(logOut, "[dev-mode] Simulated %s of %s (%s)\n", req.Action, ext, pkgName)
		}

		curRt, err := m.store.GetPHPRuntime(bgCtx, ver)
		if err != nil {
			return err
		}
		if isRemove {
			var filtered []string
			for _, e := range curRt.Extensions {
				if e != ext {
					filtered = append(filtered, e)
				}
			}
			curRt.Extensions = filtered
		} else if !slices.Contains(curRt.Extensions, ext) {
			curRt.Extensions = append(curRt.Extensions, ext)
		}
		if err := m.store.UpsertPHPRuntime(bgCtx, curRt); err != nil {
			return err
		}
		_ = m.store.WriteAudit(bgCtx, actor, ip, "php.extension", ver+":"+ext, "success", req.Action)
		return nil
	})
	if err != nil {
		writeErr(w, http.StatusInternalServerError, "TASK_SUBMIT_FAILED", err.Error(), nil)
		return
	}
	writeJSON(w, http.StatusAccepted, map[string]any{"task_id": tRec.ID})
}

func (m *Module) handleUpdateINI(w http.ResponseWriter, r *http.Request) {
	ctx := r.Context()
	ver := strings.TrimSpace(r.PathValue("version"))
	rt, err := m.store.GetPHPRuntime(ctx, ver)
	if err != nil || !rt.Installed {
		writeErr(w, http.StatusBadRequest, "PHP_NOT_INSTALLED", fmt.Sprintf("PHP %s 尚未安装", ver), nil)
		return
	}

	var req struct {
		Overrides map[string]string `json:"ini_overrides"`
	}
	if err := json.NewDecoder(http.MaxBytesReader(w, r.Body, 32768)).Decode(&req); err != nil {
		writeErr(w, http.StatusBadRequest, "INVALID_JSON", "请求格式无效", nil)
		return
	}
	rendered, err := RenderINIDropIn(req.Overrides)
	if err != nil {
		writeErr(w, http.StatusBadRequest, "INVALID_INI", err.Error(), nil)
		return
	}

	layout := ResolveLayout(m.plat.Info(), ver, m.cfg.Paths.DataDir, "all", nil)
	if err := os.MkdirAll(filepath.Dir(layout.INIDropIn), 0o755); err != nil {
		writeErr(w, http.StatusInternalServerError, "MKDIR_FAILED", err.Error(), nil)
		return
	}
	if err := os.WriteFile(layout.INIDropIn, []byte(rendered), 0o644); err != nil {
		writeErr(w, http.StatusInternalServerError, "WRITE_INI_FAILED", err.Error(), nil)
		return
	}
	rt.INIOverrides = req.Overrides
	if err := m.store.UpsertPHPRuntime(ctx, rt); err != nil {
		writeErr(w, http.StatusInternalServerError, "DB_ERROR", err.Error(), nil)
		return
	}
	if os.Geteuid() == 0 {
		_ = m.plat.Service().Reload(layout.FPMService)
	}

	actor, ip := m.actorIP(r)
	_ = m.store.WriteAudit(ctx, actor, ip, "php.update_ini", ver, "success", "")
	writeJSON(w, http.StatusOK, map[string]any{"updated": true})
}

func (m *Module) handleServiceAction(w http.ResponseWriter, r *http.Request) {
	ver := strings.TrimSpace(r.PathValue("version"))
	action := strings.ToLower(strings.TrimSpace(r.PathValue("action")))
	layout := ResolveLayout(m.plat.Info(), ver, m.cfg.Paths.DataDir, "all", nil)

	if os.Geteuid() == 0 {
		var err error
		switch action {
		case "start":
			err = m.plat.Service().Start(layout.FPMService)
		case "stop":
			err = m.plat.Service().Stop(layout.FPMService)
		case "restart":
			err = m.plat.Service().Restart(layout.FPMService)
		case "reload":
			err = m.plat.Service().Reload(layout.FPMService)
		default:
			writeErr(w, http.StatusBadRequest, "INVALID_ACTION", "不支持的操作", nil)
			return
		}
		if err != nil {
			writeErr(w, http.StatusBadRequest, "FPM_SERVICE_ERROR", err.Error(), nil)
			return
		}
	}
	actor, ip := m.actorIP(r)
	_ = m.store.WriteAudit(r.Context(), actor, ip, "php.service."+action, ver, "success", "")
	writeJSON(w, http.StatusOK, map[string]any{"ok": true})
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
