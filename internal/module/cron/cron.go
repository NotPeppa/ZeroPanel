package cron

import (
	"context"
	"encoding/json"
	"fmt"
	"net/http"
	"strconv"
	"strings"

	"github.com/NotPeppa/ZeroPanel/internal/config"
	"github.com/NotPeppa/ZeroPanel/internal/ipc"
	"github.com/NotPeppa/ZeroPanel/internal/store"
	"github.com/NotPeppa/ZeroPanel/internal/system"
)

type Module struct {
	plat    system.Platform
	cfgPath string
	cfg     *config.Config
	store   *store.Store
}

func New(plat system.Platform, cfgPath string, cfg *config.Config, st *store.Store) *Module {
	return &Module{
		plat:    plat,
		cfgPath: cfgPath,
		cfg:     cfg,
		store:   st,
	}
}

func (m *Module) ID() string                                { return "cron" }
func (m *Module) Name() string                              { return "计划任务" }
func (m *Module) Available(p system.Platform) (bool, string) { return true, "" }
func (m *Module) Start(ctx context.Context) error {
	return SyncSystemCron(ctx, m.plat, m.cfgPath, m.cfg, m.store)
}
func (m *Module) Stop(ctx context.Context) error { return nil }

func (m *Module) Register(mux *http.ServeMux) {
	mux.HandleFunc("GET /api/v1/nodes/{node}/cron", m.handleList)
	mux.HandleFunc("POST /api/v1/nodes/{node}/cron", m.handleCreate)
	mux.HandleFunc("PUT /api/v1/nodes/{node}/cron/{id}", m.handleUpdate)
	mux.HandleFunc("POST /api/v1/nodes/{node}/cron/{id}/toggle", m.handleToggle)
	mux.HandleFunc("POST /api/v1/nodes/{node}/cron/{id}/run", m.handleTriggerRun)
	mux.HandleFunc("GET /api/v1/nodes/{node}/cron/{id}/runs", m.handleListRuns)
	mux.HandleFunc("DELETE /api/v1/nodes/{node}/cron/{id}", m.handleDelete)
}

func (m *Module) handleList(w http.ResponseWriter, r *http.Request) {
	items, err := m.store.ListCronJobs(r.Context())
	if err != nil {
		writeErr(w, http.StatusInternalServerError, "DB_ERROR", err.Error())
		return
	}
	if items == nil {
		items = []store.CronJob{}
	}
	writeJSON(w, http.StatusOK, map[string]any{"items": items})
}

type jobPayload struct {
	Name       string `json:"name"`
	Schedule   string `json:"schedule"`
	Command    string `json:"command"`
	RunUser    string `json:"run_user"`
	TimeoutSec int    `json:"timeout_sec"`
	Enabled    *bool  `json:"enabled"`
}

func (m *Module) validatePayload(req *jobPayload) error {
	req.Name = strings.TrimSpace(req.Name)
	req.Schedule = strings.Join(strings.Fields(req.Schedule), " ")
	req.Command = strings.TrimSpace(req.Command)
	req.RunUser = strings.TrimSpace(req.RunUser)
	if req.RunUser == "" {
		req.RunUser = "root"
	}
	if req.Name == "" || req.Command == "" {
		return fmt.Errorf("任务名称和执行命令不能为空")
	}
	if err := ValidateSchedule(req.Schedule); err != nil {
		return err
	}
	// Allow "root" or validated site user (§9.3.1)
	if req.RunUser != "root" {
		if err := m.plat.Users().ValidateSiteUser(req.RunUser); err != nil {
			return err
		}
	}
	if req.TimeoutSec <= 0 {
		req.TimeoutSec = 3600
	}
	return nil
}

func (m *Module) handleCreate(w http.ResponseWriter, r *http.Request) {
	var req jobPayload
	if err := json.NewDecoder(http.MaxBytesReader(w, r.Body, 32768)).Decode(&req); err != nil {
		writeErr(w, http.StatusBadRequest, "INVALID_JSON", "请求格式错误")
		return
	}
	if err := m.validatePayload(&req); err != nil {
		writeErr(w, http.StatusBadRequest, "INVALID_CRON_JOB", err.Error())
		return
	}
	enabled := true
	if req.Enabled != nil {
		enabled = *req.Enabled
	}

	created, err := m.store.CreateCronJob(r.Context(), &store.CronJob{
		Name:       req.Name,
		Schedule:   req.Schedule,
		Command:    req.Command,
		RunUser:    req.RunUser,
		TimeoutSec: req.TimeoutSec,
		Enabled:    enabled,
	})
	if err != nil {
		writeErr(w, http.StatusInternalServerError, "DB_ERROR", err.Error())
		return
	}
	if err := SyncSystemCron(r.Context(), m.plat, m.cfgPath, m.cfg, m.store); err != nil {
		writeErr(w, http.StatusInternalServerError, "CRON_SYNC_FAILED", err.Error())
		return
	}
	m.audit(r, "cron.create", created.Name, "success", fmt.Sprintf("id=%d schedule=%s", created.ID, created.Schedule))
	writeJSON(w, http.StatusCreated, map[string]any{"item": created})
}

func (m *Module) handleUpdate(w http.ResponseWriter, r *http.Request) {
	id, err := strconv.ParseInt(r.PathValue("id"), 10, 64)
	if err != nil {
		writeErr(w, http.StatusBadRequest, "INVALID_ID", "无效任务 ID")
		return
	}
	existing, err := m.store.GetCronJob(r.Context(), id)
	if err != nil {
		writeErr(w, http.StatusNotFound, "JOB_NOT_FOUND", "计划任务不存在")
		return
	}

	var req jobPayload
	if err := json.NewDecoder(http.MaxBytesReader(w, r.Body, 32768)).Decode(&req); err != nil {
		writeErr(w, http.StatusBadRequest, "INVALID_JSON", "请求格式错误")
		return
	}
	if err := m.validatePayload(&req); err != nil {
		writeErr(w, http.StatusBadRequest, "INVALID_CRON_JOB", err.Error())
		return
	}
	enabled := existing.Enabled
	if req.Enabled != nil {
		enabled = *req.Enabled
	}

	existing.Name = req.Name
	existing.Schedule = req.Schedule
	existing.Command = req.Command
	existing.RunUser = req.RunUser
	existing.TimeoutSec = req.TimeoutSec
	existing.Enabled = enabled

	if err := m.store.UpdateCronJob(r.Context(), existing); err != nil {
		writeErr(w, http.StatusInternalServerError, "DB_ERROR", err.Error())
		return
	}
	if err := SyncSystemCron(r.Context(), m.plat, m.cfgPath, m.cfg, m.store); err != nil {
		writeErr(w, http.StatusInternalServerError, "CRON_SYNC_FAILED", err.Error())
		return
	}
	m.audit(r, "cron.update", existing.Name, "success", fmt.Sprintf("id=%d", id))
	writeJSON(w, http.StatusOK, map[string]any{"item": existing})
}

func (m *Module) handleToggle(w http.ResponseWriter, r *http.Request) {
	id, err := strconv.ParseInt(r.PathValue("id"), 10, 64)
	if err != nil {
		writeErr(w, http.StatusBadRequest, "INVALID_ID", "无效任务 ID")
		return
	}
	var req struct {
		Enabled bool `json:"enabled"`
	}
	if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
		writeErr(w, http.StatusBadRequest, "INVALID_JSON", "请求格式错误")
		return
	}
	if err := m.store.SetCronJobEnabled(r.Context(), id, req.Enabled); err != nil {
		writeErr(w, http.StatusNotFound, "JOB_NOT_FOUND", "计划任务不存在")
		return
	}
	if err := SyncSystemCron(r.Context(), m.plat, m.cfgPath, m.cfg, m.store); err != nil {
		writeErr(w, http.StatusInternalServerError, "CRON_SYNC_FAILED", err.Error())
		return
	}
	m.audit(r, "cron.toggle", strconv.FormatInt(id, 10), "success", fmt.Sprintf("enabled=%v", req.Enabled))
	writeJSON(w, http.StatusOK, map[string]any{"enabled": req.Enabled})
}

func (m *Module) handleTriggerRun(w http.ResponseWriter, r *http.Request) {
	id, err := strconv.ParseInt(r.PathValue("id"), 10, 64)
	if err != nil {
		writeErr(w, http.StatusBadRequest, "INVALID_ID", "无效任务 ID")
		return
	}
	rec, err := ExecuteJob(r.Context(), m.cfg, m.store, id)
	if err != nil && rec == nil {
		writeErr(w, http.StatusNotFound, "JOB_NOT_FOUND", err.Error())
		return
	}
	m.audit(r, "cron.manual_run", strconv.FormatInt(id, 10), rec.Status, fmt.Sprintf("exit=%d", rec.ExitCode))
	writeJSON(w, http.StatusOK, map[string]any{"run": rec})
}

func (m *Module) handleListRuns(w http.ResponseWriter, r *http.Request) {
	id, err := strconv.ParseInt(r.PathValue("id"), 10, 64)
	if err != nil {
		writeErr(w, http.StatusBadRequest, "INVALID_ID", "无效任务 ID")
		return
	}
	runs, err := m.store.ListCronRuns(r.Context(), id, 30)
	if err != nil {
		writeErr(w, http.StatusInternalServerError, "DB_ERROR", err.Error())
		return
	}
	if runs == nil {
		runs = []store.CronRun{}
	}
	writeJSON(w, http.StatusOK, map[string]any{"items": runs})
}

func (m *Module) handleDelete(w http.ResponseWriter, r *http.Request) {
	id, err := strconv.ParseInt(r.PathValue("id"), 10, 64)
	if err != nil {
		writeErr(w, http.StatusBadRequest, "INVALID_ID", "无效任务 ID")
		return
	}
	if err := m.store.DeleteCronJob(r.Context(), id); err != nil {
		writeErr(w, http.StatusNotFound, "JOB_NOT_FOUND", "计划任务不存在")
		return
	}
	if err := SyncSystemCron(r.Context(), m.plat, m.cfgPath, m.cfg, m.store); err != nil {
		writeErr(w, http.StatusInternalServerError, "CRON_SYNC_FAILED", err.Error())
		return
	}
	m.audit(r, "cron.delete", strconv.FormatInt(id, 10), "success", "")
	writeJSON(w, http.StatusOK, map[string]any{"deleted": true})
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

func writeErr(w http.ResponseWriter, status int, code, message string) {
	writeJSON(w, status, map[string]any{
		"error": map[string]any{
			"code":    code,
			"message": message,
			"detail":  map[string]any{},
		},
	})
}
