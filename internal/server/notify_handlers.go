package server

import (
	"encoding/json"
	"fmt"
	"net/http"
	"slices"
	"strconv"
	"strings"

	"github.com/NotPeppa/ZeroPanel/internal/notify"
	"github.com/NotPeppa/ZeroPanel/internal/store"
)

type notifyChannelView struct {
	store.NotifyChannelRecord
	SecretHints map[string]string `json:"secret_hints"`
}

func (s *CoreServer) handleListNotifyChannels(w http.ResponseWriter, r *http.Request) {
	list, err := s.opts.Store.ListNotifyChannels(r.Context())
	if err != nil {
		WriteError(w, http.StatusInternalServerError, "DB_ERROR", err.Error(), nil)
		return
	}
	views := make([]notifyChannelView, 0, len(list))
	for _, ch := range list {
		hints := map[string]string{}
		if s.notify != nil {
			hints = s.notify.MaskedSecretsSummary(ch)
		}
		views = append(views, notifyChannelView{
			NotifyChannelRecord: ch,
			SecretHints:         hints,
		})
	}
	WriteJSON(w, http.StatusOK, map[string]any{"items": views})
}

type channelMutationPayload struct {
	Name    string            `json:"name"`
	Type    string            `json:"type"`
	Enabled *bool             `json:"enabled"`
	Config  map[string]string `json:"config"`
	Secrets map[string]string `json:"secrets"`
	Events  []string          `json:"events"`
}

func (s *CoreServer) handleCreateNotifyChannel(w http.ResponseWriter, r *http.Request) {
	claims, _ := ClaimsFromContext(r.Context())
	var req channelMutationPayload
	if err := json.NewDecoder(http.MaxBytesReader(w, r.Body, 64*1024)).Decode(&req); err != nil {
		WriteError(w, http.StatusBadRequest, "INVALID_JSON", "请求格式无效", nil)
		return
	}
	req.Name = strings.TrimSpace(req.Name)
	req.Type = strings.ToLower(strings.TrimSpace(req.Type))
	if req.Name == "" {
		WriteError(w, http.StatusBadRequest, "MISSING_NAME", "请填写通知渠道名称", nil)
		return
	}
	if !slices.Contains(notify.SupportedChannelTypes, req.Type) {
		WriteError(w, http.StatusBadRequest, "INVALID_TYPE", "不支持的通知渠道类型", nil)
		return
	}
	if req.Config == nil {
		req.Config = map[string]string{}
	}
	if req.Secrets == nil {
		req.Secrets = map[string]string{}
	}
	cleanSecrets := filterSecretKeys(req.Type, req.Secrets)
	if err := notify.ValidateChannelConfig(req.Type, req.Config, cleanSecrets); err != nil {
		WriteError(w, http.StatusBadRequest, "INVALID_CHANNEL_CONFIG", err.Error(), nil)
		return
	}

	secEnc, err := s.notify.EncryptSecrets(cleanSecrets)
	if err != nil {
		WriteError(w, http.StatusInternalServerError, "ENCRYPT_FAILED", err.Error(), nil)
		return
	}
	enabled := true
	if req.Enabled != nil {
		enabled = *req.Enabled
	}
	events := cleanEventList(req.Events)

	created, err := s.opts.Store.CreateNotifyChannel(r.Context(), &store.NotifyChannelRecord{
		Name:       req.Name,
		Type:       req.Type,
		Enabled:    enabled,
		Config:     req.Config,
		SecretsEnc: secEnc,
		Events:     events,
	})
	if err != nil {
		WriteError(w, http.StatusInternalServerError, "DB_ERROR", err.Error(), nil)
		return
	}
	_ = s.opts.Store.WriteAudit(r.Context(), claims.Username, claims.ClientIP, "notify.channel.create", created.Name, "success", created.Type)
	WriteJSON(w, http.StatusCreated, map[string]any{
		"item": notifyChannelView{
			NotifyChannelRecord: *created,
			SecretHints:         s.notify.MaskedSecretsSummary(*created),
		},
	})
}

func (s *CoreServer) handleUpdateNotifyChannel(w http.ResponseWriter, r *http.Request) {
	claims, _ := ClaimsFromContext(r.Context())
	id, err := strconv.ParseInt(r.PathValue("id"), 10, 64)
	if err != nil {
		WriteError(w, http.StatusBadRequest, "INVALID_ID", "无效渠道 ID", nil)
		return
	}
	existing, err := s.opts.Store.GetNotifyChannel(r.Context(), id)
	if err != nil {
		WriteError(w, http.StatusNotFound, "CHANNEL_NOT_FOUND", "通知渠道不存在", nil)
		return
	}

	var req channelMutationPayload
	if err := json.NewDecoder(http.MaxBytesReader(w, r.Body, 64*1024)).Decode(&req); err != nil {
		WriteError(w, http.StatusBadRequest, "INVALID_JSON", "请求格式无效", nil)
		return
	}
	req.Name = strings.TrimSpace(req.Name)
	if req.Name == "" {
		req.Name = existing.Name
	}
	chType := strings.ToLower(strings.TrimSpace(req.Type))
	if chType == "" {
		chType = existing.Type
	}
	if !slices.Contains(notify.SupportedChannelTypes, chType) {
		WriteError(w, http.StatusBadRequest, "INVALID_TYPE", "不支持的通知渠道类型", nil)
		return
	}

	mergedSecrets, _ := s.notify.DecryptSecrets(existing.SecretsEnc)
	if mergedSecrets == nil {
		mergedSecrets = map[string]string{}
	}
	if chType != existing.Type {
		mergedSecrets = map[string]string{}
	}
	for k, v := range filterSecretKeys(chType, req.Secrets) {
		if strings.TrimSpace(v) != "" {
			mergedSecrets[k] = strings.TrimSpace(v)
		}
	}

	cfgMap := req.Config
	if cfgMap == nil {
		cfgMap = existing.Config
	}
	if err := notify.ValidateChannelConfig(chType, cfgMap, mergedSecrets); err != nil {
		WriteError(w, http.StatusBadRequest, "INVALID_CHANNEL_CONFIG", err.Error(), nil)
		return
	}
	secEnc, err := s.notify.EncryptSecrets(mergedSecrets)
	if err != nil {
		WriteError(w, http.StatusInternalServerError, "ENCRYPT_FAILED", err.Error(), nil)
		return
	}

	enabled := existing.Enabled
	if req.Enabled != nil {
		enabled = *req.Enabled
	}
	events := existing.Events
	if req.Events != nil {
		events = cleanEventList(req.Events)
	}

	updated, err := s.opts.Store.UpdateNotifyChannel(r.Context(), &store.NotifyChannelRecord{
		ID:         id,
		Name:       req.Name,
		Type:       chType,
		Enabled:    enabled,
		Config:     cfgMap,
		SecretsEnc: secEnc,
		Events:     events,
	})
	if err != nil {
		WriteError(w, http.StatusInternalServerError, "DB_ERROR", err.Error(), nil)
		return
	}
	_ = s.opts.Store.WriteAudit(r.Context(), claims.Username, claims.ClientIP, "notify.channel.update", updated.Name, "success", updated.Type)
	WriteJSON(w, http.StatusOK, map[string]any{
		"item": notifyChannelView{
			NotifyChannelRecord: *updated,
			SecretHints:         s.notify.MaskedSecretsSummary(*updated),
		},
	})
}

func (s *CoreServer) handleDeleteNotifyChannel(w http.ResponseWriter, r *http.Request) {
	claims, _ := ClaimsFromContext(r.Context())
	id, err := strconv.ParseInt(r.PathValue("id"), 10, 64)
	if err != nil {
		WriteError(w, http.StatusBadRequest, "INVALID_ID", "无效渠道 ID", nil)
		return
	}
	existing, err := s.opts.Store.GetNotifyChannel(r.Context(), id)
	if err != nil {
		WriteError(w, http.StatusNotFound, "CHANNEL_NOT_FOUND", "通知渠道不存在", nil)
		return
	}
	if err := s.opts.Store.DeleteNotifyChannel(r.Context(), id); err != nil {
		WriteError(w, http.StatusInternalServerError, "DB_ERROR", err.Error(), nil)
		return
	}
	_ = s.opts.Store.WriteAudit(r.Context(), claims.Username, claims.ClientIP, "notify.channel.delete", existing.Name, "success", existing.Type)
	WriteJSON(w, http.StatusOK, map[string]any{"deleted": true})
}

func (s *CoreServer) handleTestNotifyChannel(w http.ResponseWriter, r *http.Request) {
	claims, _ := ClaimsFromContext(r.Context())
	id, err := strconv.ParseInt(r.PathValue("id"), 10, 64)
	if err != nil {
		WriteError(w, http.StatusBadRequest, "INVALID_ID", "无效渠道 ID", nil)
		return
	}
	rec, err := s.notify.TestChannel(r.Context(), id)
	if err != nil {
		_ = s.opts.Store.WriteAudit(r.Context(), claims.Username, claims.ClientIP, "notify.channel.test", strconv.FormatInt(id, 10), "failed", err.Error())
		WriteError(w, http.StatusBadRequest, "NOTIFY_TEST_FAILED", fmt.Sprintf("测试发送失败: %v", err), nil)
		return
	}
	_ = s.opts.Store.WriteAudit(r.Context(), claims.Username, claims.ClientIP, "notify.channel.test", strconv.FormatInt(id, 10), "success", "")
	WriteJSON(w, http.StatusOK, map[string]any{"ok": true, "notification": rec})
}

func (s *CoreServer) handleGetAlertPolicy(w http.ResponseWriter, r *http.Request) {
	pol := s.notify.LoadPolicy(r.Context())
	WriteJSON(w, http.StatusOK, map[string]any{"policy": pol})
}

func (s *CoreServer) handleSaveAlertPolicy(w http.ResponseWriter, r *http.Request) {
	claims, _ := ClaimsFromContext(r.Context())
	var pol notify.AlertPolicy
	if err := json.NewDecoder(http.MaxBytesReader(w, r.Body, 32*1024)).Decode(&pol); err != nil {
		WriteError(w, http.StatusBadRequest, "INVALID_JSON", "请求格式无效", nil)
		return
	}
	if err := s.notify.SavePolicy(r.Context(), pol); err != nil {
		WriteError(w, http.StatusBadRequest, "INVALID_ALERT_POLICY", err.Error(), nil)
		return
	}
	_ = s.opts.Store.WriteAudit(r.Context(), claims.Username, claims.ClientIP, "notify.policy.save", "panel", "success", fmt.Sprintf("enabled=%v", pol.Enabled))
	WriteJSON(w, http.StatusOK, map[string]any{"policy": s.notify.LoadPolicy(r.Context())})
}

func (s *CoreServer) handleUpsertNodeResourceOverride(w http.ResponseWriter, r *http.Request) {
	claims, _ := ClaimsFromContext(r.Context())
	nodeID := strings.TrimSpace(r.PathValue("id"))
	if nodeID == "" {
		WriteError(w, http.StatusBadRequest, "INVALID_NODE_ID", "无效节点 ID", nil)
		return
	}
	var ov notify.NodeResourceOverride
	if err := json.NewDecoder(http.MaxBytesReader(w, r.Body, 16*1024)).Decode(&ov); err != nil {
		WriteError(w, http.StatusBadRequest, "INVALID_JSON", "请求格式无效", nil)
		return
	}
	pol := s.notify.LoadPolicy(r.Context())
	if pol.NodeOverrides == nil {
		pol.NodeOverrides = map[string]notify.NodeResourceOverride{}
	}
	pol.NodeOverrides[nodeID] = ov
	if err := s.notify.SavePolicy(r.Context(), pol); err != nil {
		WriteError(w, http.StatusBadRequest, "INVALID_ALERT_POLICY", err.Error(), nil)
		return
	}
	_ = s.opts.Store.WriteAudit(r.Context(), claims.Username, claims.ClientIP, "notify.policy.node_override", nodeID, "success",
		fmt.Sprintf("enabled=%v cpu=%.0f mem=%.0f disk=%.0f", ov.Enabled, ov.CPUThreshold, ov.MemThreshold, ov.DiskThreshold))
	WriteJSON(w, http.StatusOK, map[string]any{"policy": s.notify.LoadPolicy(r.Context())})
}

func (s *CoreServer) handleDeleteNodeResourceOverride(w http.ResponseWriter, r *http.Request) {
	claims, _ := ClaimsFromContext(r.Context())
	nodeID := strings.TrimSpace(r.PathValue("id"))
	if nodeID == "" {
		WriteError(w, http.StatusBadRequest, "INVALID_NODE_ID", "无效节点 ID", nil)
		return
	}
	pol := s.notify.LoadPolicy(r.Context())
	delete(pol.NodeOverrides, nodeID)
	if err := s.notify.SavePolicy(r.Context(), pol); err != nil {
		WriteError(w, http.StatusBadRequest, "INVALID_ALERT_POLICY", err.Error(), nil)
		return
	}
	_ = s.opts.Store.WriteAudit(r.Context(), claims.Username, claims.ClientIP, "notify.policy.node_override_delete", nodeID, "success", "")
	WriteJSON(w, http.StatusOK, map[string]any{"policy": s.notify.LoadPolicy(r.Context())})
}

func (s *CoreServer) handleListNotifications(w http.ResponseWriter, r *http.Request) {
	q := r.URL.Query()
	cat := strings.TrimSpace(q.Get("category"))
	unreadOnly := q.Get("unread_only") == "true"
	page, _ := strconv.Atoi(q.Get("page"))
	size, _ := strconv.Atoi(q.Get("size"))

	items, total, err := s.opts.Store.ListNotifications(r.Context(), cat, unreadOnly, page, size)
	if err != nil {
		WriteError(w, http.StatusInternalServerError, "DB_ERROR", err.Error(), nil)
		return
	}
	if items == nil {
		items = []store.NotificationRecord{}
	}
	unread, _ := s.opts.Store.CountUnreadNotifications(r.Context())
	WriteJSON(w, http.StatusOK, map[string]any{
		"items":        items,
		"total":        total,
		"unread_count": unread,
	})
}

func (s *CoreServer) handleUnreadNotificationCount(w http.ResponseWriter, r *http.Request) {
	unread, _ := s.opts.Store.CountUnreadNotifications(r.Context())
	WriteJSON(w, http.StatusOK, map[string]any{"unread_count": unread})
}

func (s *CoreServer) handleMarkNotificationsRead(w http.ResponseWriter, r *http.Request) {
	var req struct {
		IDs []int64 `json:"ids"`
		All bool    `json:"all"`
	}
	_ = json.NewDecoder(http.MaxBytesReader(w, r.Body, 16*1024)).Decode(&req)
	if err := s.opts.Store.MarkNotificationsRead(r.Context(), req.IDs, req.All); err != nil {
		WriteError(w, http.StatusInternalServerError, "DB_ERROR", err.Error(), nil)
		return
	}
	unread, _ := s.opts.Store.CountUnreadNotifications(r.Context())
	WriteJSON(w, http.StatusOK, map[string]any{"ok": true, "unread_count": unread})
}

func (s *CoreServer) handleClearNotifications(w http.ResponseWriter, r *http.Request) {
	claims, _ := ClaimsFromContext(r.Context())
	if err := s.opts.Store.ClearNotifications(r.Context()); err != nil {
		WriteError(w, http.StatusInternalServerError, "DB_ERROR", err.Error(), nil)
		return
	}
	_ = s.opts.Store.WriteAudit(r.Context(), claims.Username, claims.ClientIP, "notify.messages.clear", "panel", "success", "")
	WriteJSON(w, http.StatusOK, map[string]any{"cleared": true})
}

func filterSecretKeys(chType string, raw map[string]string) map[string]string {
	out := make(map[string]string)
	if raw == nil {
		return out
	}
	allowed := notify.SecretKeysForType(chType)
	for _, k := range allowed {
		if v, ok := raw[k]; ok {
			out[k] = strings.TrimSpace(v)
		}
	}
	return out
}

func cleanEventList(in []string) []string {
	if len(in) == 0 || slices.Contains(in, "*") {
		return []string{"*"}
	}
	var out []string
	seen := make(map[string]bool)
	for _, e := range in {
		c := strings.ToLower(strings.TrimSpace(e))
		if c != "" && !seen[c] {
			seen[c] = true
			out = append(out, c)
		}
	}
	if len(out) == 0 {
		return []string{"*"}
	}
	return out
}
