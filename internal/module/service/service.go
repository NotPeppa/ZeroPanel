package service

import (
	"context"
	"encoding/json"
	"fmt"
	"net/http"
	"regexp"
	"strconv"
	"strings"

	"github.com/NotPeppa/ZeroPanel/internal/ipc"
	"github.com/NotPeppa/ZeroPanel/internal/store"
	"github.com/NotPeppa/ZeroPanel/internal/system"
)

var validServiceNameRe = regexp.MustCompile(`^[a-zA-Z0-9@_.-]{1,128}$`)

type Module struct {
	plat  system.Platform
	store *store.Store
}

func New(plat system.Platform, st *store.Store) *Module {
	return &Module{plat: plat, store: st}
}

func (m *Module) ID() string                                { return "service" }
func (m *Module) Name() string                              { return "系统服务" }
func (m *Module) Available(p system.Platform) (bool, string) { return true, "" }
func (m *Module) Start(ctx context.Context) error           { return nil }
func (m *Module) Stop(ctx context.Context) error            { return nil }

func (m *Module) Register(mux *http.ServeMux) {
	mux.HandleFunc("GET /api/v1/nodes/{node}/services", m.handleList)
	mux.HandleFunc("POST /api/v1/nodes/{node}/services/{name}/{action}", m.handleAction)
	mux.HandleFunc("GET /api/v1/nodes/{node}/services/{name}/logs", m.handleLogs)
}

func (m *Module) handleList(w http.ResponseWriter, r *http.Request) {
	search := strings.ToLower(strings.TrimSpace(r.URL.Query().Get("search")))
	svcMgr := m.plat.Service()
	all, err := svcMgr.List()
	if err != nil {
		writeErr(w, http.StatusInternalServerError, "SERVICE_LIST_FAILED", err.Error(), nil)
		return
	}
	var items []system.ServiceStatus
	for _, s := range all {
		if search != "" && !strings.Contains(strings.ToLower(s.Name), search) && !strings.Contains(strings.ToLower(s.Summary), search) {
			continue
		}
		items = append(items, s)
	}
	if items == nil {
		items = []system.ServiceStatus{}
	}
	writeJSON(w, http.StatusOK, map[string]any{
		"init_system": svcMgr.Name(),
		"items":       items,
	})
}

func (m *Module) handleAction(w http.ResponseWriter, r *http.Request) {
	name := strings.TrimSpace(r.PathValue("name"))
	action := strings.ToLower(strings.TrimSpace(r.PathValue("action")))
	if !validServiceNameRe.MatchString(name) {
		writeErr(w, http.StatusBadRequest, "INVALID_SERVICE_NAME", "非法服务名称", nil)
		return
	}
	if name == "zeropanel" && (action == "stop" || action == "disable") {
		writeErr(w, http.StatusForbidden, "SELF_SERVICE_PROTECTED", "禁止在 Web 端停止或禁用面板自身服务，请通过 SSH 执行 zp 菜单操作", nil)
		return
	}

	svcMgr := m.plat.Service()
	var err error
	switch action {
	case "start":
		err = svcMgr.Start(name)
	case "stop":
		err = svcMgr.Stop(name)
	case "restart":
		err = svcMgr.Restart(name)
	case "reload":
		err = svcMgr.Reload(name)
	case "enable":
		err = svcMgr.Enable(name)
	case "disable":
		err = svcMgr.Disable(name)
	default:
		writeErr(w, http.StatusBadRequest, "INVALID_ACTION", fmt.Sprintf("不支持的服务操作 %q", action), nil)
		return
	}

	result := "success"
	detail := ""
	if err != nil {
		result = "failed"
		detail = err.Error()
	}
	m.audit(r, "service."+action, name, result, detail)
	if err != nil {
		writeErr(w, http.StatusBadRequest, "SERVICE_ACTION_FAILED", err.Error(), nil)
		return
	}
	st, _ := svcMgr.Status(name)
	writeJSON(w, http.StatusOK, map[string]any{"ok": true, "status": st})
}

func (m *Module) handleLogs(w http.ResponseWriter, r *http.Request) {
	name := strings.TrimSpace(r.PathValue("name"))
	if !validServiceNameRe.MatchString(name) {
		writeErr(w, http.StatusBadRequest, "INVALID_SERVICE_NAME", "非法服务名称", nil)
		return
	}
	lines, _ := strconv.Atoi(r.URL.Query().Get("lines"))
	if lines <= 0 || lines > 1000 {
		lines = 120
	}
	logs, err := m.plat.Service().Logs(name, lines)
	if err != nil {
		writeErr(w, http.StatusBadRequest, "SERVICE_LOGS_FAILED", err.Error(), nil)
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{
		"name":        name,
		"init_system": m.plat.Service().Name(),
		"logs":        logs,
	})
}

func (m *Module) audit(r *http.Request, action, target, result, detail string) {
	if m.store == nil {
		return
	}
	actor, ip := "admin", "127.0.0.1"
	if claims, ok := ipc.ClaimsFromContext(r.Context()); ok {
		actor = claims.Username
		ip = claims.ClientIP
	}
	_ = m.store.WriteAudit(r.Context(), actor, ip, action, target, result, detail)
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
