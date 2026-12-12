package server

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"os"
	"strconv"
	"strings"
	"time"
	"unicode/utf8"

	"github.com/NotPeppa/ZeroPanel/internal/notify"
	"github.com/NotPeppa/ZeroPanel/internal/store"
	"github.com/NotPeppa/ZeroPanel/internal/uptime"
)

func (s *CoreServer) registerWebsiteMonitorRoutes() {
	s.mux.HandleFunc("GET /api/v1/website-monitors", s.requireIdentityToken(s.handleListWebsiteMonitors))
	s.mux.HandleFunc("GET /api/v1/website-monitors/{id}/round", s.requireIdentityToken(s.handleGetWebsiteMonitorRound))
	s.mux.HandleFunc("POST /api/v1/website-monitors", s.requireReverified(s.handleSaveWebsiteMonitor))
	s.mux.HandleFunc("PUT /api/v1/website-monitors/{id}", s.requireReverified(s.handleSaveWebsiteMonitor))
	s.mux.HandleFunc("DELETE /api/v1/website-monitors/{id}", s.requireReverified(s.handleDeleteWebsiteMonitor))
	s.mux.HandleFunc("GET "+uptime.PlanPath, s.handleWebsiteMonitorPlan)
	s.mux.HandleFunc("POST "+uptime.ReportPath, s.handleWebsiteMonitorReport)
}

func (s *CoreServer) handleGetWebsiteMonitorRound(w http.ResponseWriter, r *http.Request) {
	id, err := strconv.ParseInt(r.PathValue("id"), 10, 64)
	if err != nil || id <= 0 {
		WriteError(w, http.StatusBadRequest, "INVALID_ID", "无效的监控 ID", nil)
		return
	}
	checkedAt, err := time.Parse(time.RFC3339Nano, r.URL.Query().Get("checked_at"))
	if err != nil {
		WriteError(w, http.StatusBadRequest, "INVALID_ROUND", "无效的探测时间", nil)
		return
	}
	snapshot, err := s.opts.Store.GetWebsiteMonitorRound(r.Context(), id, checkedAt)
	switch {
	case errors.Is(err, store.ErrNotFound):
		WriteError(w, http.StatusNotFound, "ROUND_NOT_FOUND", "这一轮探测已不在历史记录中", nil)
	case err != nil:
		WriteError(w, http.StatusInternalServerError, "DB_ERROR", "读取节点详情失败", nil)
	default:
		WriteJSON(w, http.StatusOK, snapshot)
	}
}

func (s *CoreServer) handleListWebsiteMonitors(w http.ResponseWriter, r *http.Request) {
	items, err := s.opts.Store.ListWebsiteMonitors(r.Context())
	if err != nil {
		WriteError(w, http.StatusInternalServerError, "DB_ERROR", "读取网站监控失败", nil)
		return
	}
	type monitorView struct {
		store.WebsiteMonitor
		Status string `json:"status"`
	}
	views := make([]monitorView, 0, len(items))
	for _, item := range items {
		status := item.Snapshot.Verdict()
		if status != "pending" && time.Since(item.Snapshot.CheckedAt) > 2*uptime.Interval {
			status = "stale"
		}
		views = append(views, monitorView{WebsiteMonitor: item, Status: status})
	}
	WriteJSON(w, http.StatusOK, map[string]any{
		"items": views, "max_targets": uptime.MaxTargets, "history_size": store.WebsiteMonitorHistorySize,
	})
}

func (s *CoreServer) handleSaveWebsiteMonitor(w http.ResponseWriter, r *http.Request) {
	var id int64
	if r.Method == http.MethodPut {
		var err error
		id, err = strconv.ParseInt(r.PathValue("id"), 10, 64)
		if err != nil || id <= 0 {
			WriteError(w, http.StatusBadRequest, "INVALID_ID", "无效的监控 ID", nil)
			return
		}
	}
	var req struct {
		Name string `json:"name"`
		URL  string `json:"url"`
	}
	if err := json.NewDecoder(http.MaxBytesReader(w, r.Body, 16<<10)).Decode(&req); err != nil {
		WriteError(w, http.StatusBadRequest, "INVALID_JSON", "请求格式无效", nil)
		return
	}
	target, err := uptime.ParseURL(req.URL)
	if err != nil {
		WriteError(w, http.StatusBadRequest, "INVALID_URL", err.Error(), nil)
		return
	}
	name := strings.TrimSpace(req.Name)
	if name == "" {
		name = target.Host
	}
	if utf8.RuneCountInString(name) > 255 || strings.ContainsAny(name, "\r\n\t") {
		WriteError(w, http.StatusBadRequest, "INVALID_NAME", "监控名称须为单行且不超过 255 个字符", nil)
		return
	}
	if target.Path == "" {
		target.Path = "/"
	}
	ctx := r.Context()
	action, status := "website_monitor.create", http.StatusCreated
	if id == 0 {
		err = s.opts.Store.CreateWebsiteMonitor(ctx, name, target.String())
	} else {
		action, status = "website_monitor.update", http.StatusOK
		err = s.opts.Store.UpdateWebsiteMonitor(ctx, id, name, target.String())
	}
	switch {
	case errors.Is(err, store.ErrNotFound):
		WriteError(w, http.StatusNotFound, "MONITOR_NOT_FOUND", "该监控已被删除", nil)
		return
	case errors.Is(err, store.ErrWebsiteMonitorExists):
		WriteError(w, http.StatusConflict, "MONITOR_EXISTS", "此 URL 已在监控中", nil)
		return
	case errors.Is(err, store.ErrWebsiteMonitorLimit):
		WriteError(w, http.StatusConflict, "MONITOR_LIMIT", "已达到监控目标数量上限", nil)
		return
	case err != nil:
		WriteError(w, http.StatusInternalServerError, "DB_ERROR", "保存网站监控失败", nil)
		return
	}
	claims, _ := ClaimsFromContext(ctx)
	_ = s.opts.Store.WriteAudit(ctx, claims.Username, claims.ClientIP, action, name, "success", "")
	WriteJSON(w, status, map[string]bool{"ok": true})
}

func (s *CoreServer) handleDeleteWebsiteMonitor(w http.ResponseWriter, r *http.Request) {
	id, err := strconv.ParseInt(r.PathValue("id"), 10, 64)
	if err != nil || id <= 0 {
		WriteError(w, http.StatusBadRequest, "INVALID_ID", "无效的监控 ID", nil)
		return
	}
	ctx := r.Context()
	if err := s.opts.Store.DeleteWebsiteMonitor(ctx, id); err != nil {
		WriteError(w, http.StatusInternalServerError, "DB_ERROR", "删除网站监控失败", nil)
		return
	}
	claims, _ := ClaimsFromContext(ctx)
	_ = s.opts.Store.WriteAudit(ctx, claims.Username, claims.ClientIP, "website_monitor.delete", r.PathValue("id"), "success", "")
	WriteJSON(w, http.StatusOK, map[string]bool{"ok": true})
}

func (s *CoreServer) websiteProbeNodes(ctx context.Context) ([]uptime.Node, error) {
	cfg := s.settings.CurrentConfig()
	if cfg.Node.Role == "agent" {
		return nil, nil
	}
	localName, _ := s.opts.Store.GetSetting(ctx, "local_node_alias")
	if localName == "" {
		localName, _ = os.Hostname()
	}
	if localName == "" {
		localName = "本机"
	}
	nodes := []uptime.Node{{ID: "local", Name: localName}}
	if cfg.Node.Role == "master" {
		agents, err := s.opts.Store.ListNodes(ctx)
		if err != nil {
			return nil, err
		}
		for _, agent := range agents {
			name := agent.Name
			if name == "" {
				name = agent.Hostname
			}
			if name == "" {
				name = agent.ID
			}
			nodes = append(nodes, uptime.Node{ID: agent.ID, Name: name})
		}
	}
	return nodes, nil
}

func (s *CoreServer) handleWebsiteMonitorPlan(w http.ResponseWriter, r *http.Request) {
	if s.classifyCaller(r) != callerGateway {
		w.WriteHeader(http.StatusForbidden)
		return
	}
	ctx := r.Context()
	monitors, err := s.opts.Store.ListWebsiteMonitors(ctx)
	if err != nil {
		w.WriteHeader(http.StatusInternalServerError)
		return
	}
	var plan uptime.Plan
	if len(monitors) > 0 {
		plan.Nodes, err = s.websiteProbeNodes(ctx)
		if err != nil {
			w.WriteHeader(http.StatusInternalServerError)
			return
		}
		for _, monitor := range monitors {
			plan.Targets = append(plan.Targets, monitor.Target)
		}
	}
	WriteJSON(w, http.StatusOK, plan)
}

func buildWebsiteSnapshot(nodes []uptime.Node, report uptime.Report, id int64, checkedAt time.Time) uptime.Snapshot {
	snapshot := uptime.Snapshot{CheckedAt: checkedAt, Nodes: make([]uptime.NodeResult, 0, len(nodes))}
	for _, node := range nodes {
		snapshot.Nodes = append(snapshot.Nodes, uptime.NodeResult{Node: node, Probe: report.Results[node.ID][id]})
	}
	snapshot.Normalize()
	return snapshot
}

func (s *CoreServer) handleWebsiteMonitorReport(w http.ResponseWriter, r *http.Request) {
	if s.classifyCaller(r) != callerGateway {
		w.WriteHeader(http.StatusForbidden)
		return
	}
	var report uptime.Report
	now := time.Now()
	if err := json.NewDecoder(http.MaxBytesReader(w, r.Body, 8<<20)).Decode(&report); err != nil ||
		len(report.TargetIDs) > uptime.MaxTargets || report.StartedAt.After(now) || now.Sub(report.StartedAt) > 2*uptime.Interval {
		w.WriteHeader(http.StatusBadRequest)
		return
	}
	ctx := r.Context()
	nodes, err := s.websiteProbeNodes(ctx)
	if err != nil {
		w.WriteHeader(http.StatusInternalServerError)
		return
	}
	for _, id := range report.TargetIDs {
		snapshot := buildWebsiteSnapshot(nodes, report, id, now.UTC())
		if err := s.opts.Store.SaveWebsiteMonitorSnapshot(ctx, id, report.StartedAt, snapshot); err != nil {
			w.WriteHeader(http.StatusInternalServerError)
			return
		}
	}
	select {
	case s.websiteMonitorWake <- struct{}{}:
	default:
	}
	w.WriteHeader(http.StatusNoContent)
}

func (s *CoreServer) RunWebsiteMonitorAlerts(ctx context.Context) {
	for {
		if s.settings.CurrentConfig().Node.Role != "agent" {
			s.evaluateWebsiteMonitorAlerts(ctx)
		}
		select {
		case <-ctx.Done():
			return
		case <-s.websiteMonitorWake:
		}
	}
}

func (s *CoreServer) evaluateWebsiteMonitorAlerts(ctx context.Context) {
	policy := s.notify.LoadPolicy(ctx)
	if !policy.Enabled {
		return
	}
	items, err := s.opts.Store.ListWebsiteMonitors(ctx)
	if err != nil {
		s.opts.Logger.Warn("read website monitor alerts", "err", err)
		return
	}
	for _, item := range items {
		if time.Since(item.Snapshot.CheckedAt) > 2*uptime.Interval {
			continue
		}
		verdict := item.Snapshot.Verdict()
		firing := verdict == "down"
		if verdict == "unknown" || verdict == "pending" || firing == item.Alerting {
			continue
		}
		if err := s.sendWebsiteMonitorAlert(ctx, item, firing, policy.NotifyRecovery); err != nil {
			s.opts.Logger.Warn("save website monitor alert", "id", item.ID, "err", err)
		}
	}
}

func (s *CoreServer) sendWebsiteMonitorAlert(ctx context.Context, item store.WebsiteMonitor, firing, notifyRecovery bool) error {
	if firing || notifyRecovery {
		var names []string
		for _, node := range item.Snapshot.Nodes {
			if node.Status == "failed" {
				names = append(names, node.Name)
			}
		}
		severity, title := "critical", "网站不可用"
		if !firing {
			severity, title = "recovery", "网站可用性恢复"
		}
		body := fmt.Sprintf("%d / %d 个节点探测失败，%d 个节点结果未知。",
			item.Snapshot.Failed, len(item.Snapshot.Nodes), item.Snapshot.Unknown)
		if len(names) > 0 {
			body += " 失败节点：" + strings.Join(names, "、") + "。"
		}
		deliveryCtx, cancel := context.WithTimeout(ctx, 30*time.Second)
		defer cancel()
		record, err := s.notify.Emit(deliveryCtx, notify.Message{
			Category: "website", Severity: severity, EventKey: fmt.Sprintf("website.uptime.%d", item.ID),
			Title: title + " · " + item.Name, Body: body,
		}, true)
		if err != nil || record == nil {
			return err
		}
	}
	return s.opts.Store.SetWebsiteMonitorAlerting(ctx, item.Target, firing)
}
