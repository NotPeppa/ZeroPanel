package cert

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"os"
	"strconv"
	"strings"
	"sync"

	"github.com/NotPeppa/ZeroPanel/internal/store"
)

// RemoteDispatchFunc forwards an HTTP JSON request from Master Core through its local Gateway
// tunnel to a target Agent node. origReq may be nil for background/CLI-initiated pushes.
type RemoteDispatchFunc func(ctx context.Context, origReq *http.Request, nodeID, method, apiPath string, body any) (int, []byte, error)

type SyncCertPayload struct {
	SyncSourceKey string `json:"sync_source_key"`
	Name          string `json:"name"`
	CertPEM       string `json:"cert_pem"`
	KeyPEM        string `json:"key_pem"`
}

type CertSyncResult struct {
	NodeID       string `json:"node_id"`
	Status       string `json:"status"` // "success" | "failed"
	RemoteCertID int64  `json:"remote_cert_id,omitempty"`
	Reloaded     bool   `json:"reloaded"`
	Error        string `json:"error,omitempty"`
}

func (m *Module) SetRemoteDispatch(fn RemoteDispatchFunc) {
	m.remoteDispatch = fn
}

func masterSyncSourceKey(certID int64) string {
	return fmt.Sprintf("master:%d", certID)
}

// handleUpdateCertContent replaces PEM cert/key material for an existing custom/self-signed certificate,
// reloads the local web server, and automatically syncs to bound Agent nodes when enabled.
func (m *Module) handleUpdateCertContent(w http.ResponseWriter, r *http.Request) {
	id, err := strconv.ParseInt(r.PathValue("id"), 10, 64)
	if err != nil {
		writeErr(w, http.StatusBadRequest, "INVALID_ID", "无效证书 ID")
		return
	}
	c, err := m.store.GetCertificate(r.Context(), id)
	if err != nil {
		writeErr(w, http.StatusNotFound, "CERT_NOT_FOUND", "证书不存在")
		return
	}
	if c.Source == "synced" {
		writeErr(w, http.StatusBadRequest, "SYNCED_CERT_READONLY", "该证书由主节点同步托管，请在主节点更新后下发")
		return
	}

	var req struct {
		Name     string `json:"name"`
		CertPEM  string `json:"cert_pem"`
		KeyPEM   string `json:"key_pem"`
		AutoSync *bool  `json:"auto_sync"`
	}
	if err := json.NewDecoder(http.MaxBytesReader(w, r.Body, 256*1024)).Decode(&req); err != nil {
		writeErr(w, http.StatusBadRequest, "INVALID_JSON", "请求格式无效")
		return
	}
	meta, err := ParseAndValidatePair([]byte(req.CertPEM), []byte(req.KeyPEM))
	if err != nil {
		writeErr(w, http.StatusBadRequest, "INVALID_CERT_PAIR", err.Error())
		return
	}

	certPath, keyPath, err := SaveCertFiles(m.certsDir(), c.ID, []byte(req.CertPEM), []byte(req.KeyPEM))
	if err != nil {
		writeErr(w, http.StatusInternalServerError, "SAVE_CERT_FAILED", err.Error())
		return
	}

	if trimmed := strings.TrimSpace(req.Name); trimmed != "" {
		c.Name = trimmed
	}
	c.Domains = meta.Domains
	c.CertPath = certPath
	c.KeyPath = keyPath
	c.Issuer = meta.Issuer
	c.NotBefore = meta.NotBefore
	c.NotAfter = meta.NotAfter
	if err := m.store.UpdateCertificateContent(r.Context(), c); err != nil {
		writeErr(w, http.StatusInternalServerError, "DB_ERROR", err.Error())
		return
	}

	reloaded := false
	reloadErr := ""
	if m.reloadWebServer != nil {
		if rErr := m.reloadWebServer(); rErr != nil {
			reloadErr = rErr.Error()
		} else {
			reloaded = true
		}
	}

	shouldAutoSync := true
	if req.AutoSync != nil {
		shouldAutoSync = *req.AutoSync
	}

	var syncResults []CertSyncResult
	if shouldAutoSync && m.cfg.Node.Role == "master" {
		syncResults, _ = m.SyncCertificateToAutoTargets(r.Context(), r, c.ID, nil)
	}

	m.audit(r, "cert.update_content", c.Name, "success", strings.Join(meta.Domains, ","))
	writeJSON(w, http.StatusOK, map[string]any{
		"item":         c,
		"reloaded":     reloaded,
		"reload_error": reloadErr,
		"sync_results": syncResults,
	})
}

// handleSetSyncTargets saves the target Agent nodes and auto_sync flag for a Master certificate.
func (m *Module) handleSetSyncTargets(w http.ResponseWriter, r *http.Request) {
	if m.cfg.Node.Role != "master" {
		writeErr(w, http.StatusBadRequest, "MASTER_ROLE_REQUIRED", "仅主节点支持配置证书分发目标")
		return
	}
	id, err := strconv.ParseInt(r.PathValue("id"), 10, 64)
	if err != nil {
		writeErr(w, http.StatusBadRequest, "INVALID_ID", "无效证书 ID")
		return
	}
	c, err := m.store.GetCertificate(r.Context(), id)
	if err != nil {
		writeErr(w, http.StatusNotFound, "CERT_NOT_FOUND", "证书不存在")
		return
	}
	if c.Source == "synced" {
		writeErr(w, http.StatusBadRequest, "SYNCED_CERT_CANNOT_DISPATCH", "同步副本证书不支持再次分发")
		return
	}

	var req struct {
		NodeIDs  []string `json:"node_ids"`
		AutoSync bool     `json:"auto_sync"`
	}
	if err := json.NewDecoder(http.MaxBytesReader(w, r.Body, 64*1024)).Decode(&req); err != nil {
		writeErr(w, http.StatusBadRequest, "INVALID_JSON", "请求格式无效")
		return
	}

	if err := m.store.SetCertSyncTargets(r.Context(), id, req.NodeIDs, req.AutoSync); err != nil {
		writeErr(w, http.StatusInternalServerError, "DB_ERROR", err.Error())
		return
	}
	targets, _ := m.store.ListCertSyncTargets(r.Context(), id)
	if targets == nil {
		targets = []store.CertSyncTarget{}
	}
	m.audit(r, "cert.sync_targets", c.Name, "success", fmt.Sprintf("nodes=%d auto=%v", len(targets), req.AutoSync))
	writeJSON(w, http.StatusOK, map[string]any{"sync_targets": targets})
}

// handleSyncCertToNodes manually pushes a Master certificate (ACME / custom / self-signed) to target Agent nodes.
func (m *Module) handleSyncCertToNodes(w http.ResponseWriter, r *http.Request) {
	if m.cfg.Node.Role != "master" {
		writeErr(w, http.StatusBadRequest, "MASTER_ROLE_REQUIRED", "仅主节点支持向子节点下发证书")
		return
	}
	id, err := strconv.ParseInt(r.PathValue("id"), 10, 64)
	if err != nil {
		writeErr(w, http.StatusBadRequest, "INVALID_ID", "无效证书 ID")
		return
	}
	c, err := m.store.GetCertificate(r.Context(), id)
	if err != nil {
		writeErr(w, http.StatusNotFound, "CERT_NOT_FOUND", "证书不存在")
		return
	}
	if c.Source == "synced" {
		writeErr(w, http.StatusBadRequest, "SYNCED_CERT_CANNOT_DISPATCH", "同步副本证书不支持再次分发")
		return
	}

	var req struct {
		NodeIDs     []string `json:"node_ids"`
		SaveTargets *bool    `json:"save_targets"`
		AutoSync    *bool    `json:"auto_sync"`
	}
	if r.Body != nil {
		if err := json.NewDecoder(http.MaxBytesReader(w, r.Body, 64*1024)).Decode(&req); err != nil && !errors.Is(err, io.EOF) {
			writeErr(w, http.StatusBadRequest, "INVALID_JSON", "请求格式无效")
			return
		}
	}

	targetIDs := cleanNodeIDs(req.NodeIDs)
	if len(targetIDs) == 0 {
		saved, _ := m.store.ListCertSyncTargets(r.Context(), id)
		for _, t := range saved {
			targetIDs = append(targetIDs, t.NodeID)
		}
	} else if req.SaveTargets == nil || *req.SaveTargets {
		autoSync := true
		if req.AutoSync != nil {
			autoSync = *req.AutoSync
		}
		if err := m.store.SetCertSyncTargets(r.Context(), id, targetIDs, autoSync); err != nil {
			writeErr(w, http.StatusInternalServerError, "DB_ERROR", err.Error())
			return
		}
	}

	if len(targetIDs) == 0 {
		writeErr(w, http.StatusBadRequest, "MISSING_NODES", "请至少选择一个目标子节点")
		return
	}

	results, err := m.pushCertificateToNodes(r.Context(), r, c, targetIDs, req.AutoSync, nil)
	if err != nil {
		writeErr(w, http.StatusInternalServerError, "SYNC_PREPARE_FAILED", err.Error())
		return
	}

	succeeded := 0
	failed := 0
	for _, res := range results {
		if res.Status == "success" {
			succeeded++
		} else {
			failed++
		}
	}
	targets, _ := m.store.ListCertSyncTargets(r.Context(), id)
	if targets == nil {
		targets = []store.CertSyncTarget{}
	}

	m.audit(r, "cert.sync", c.Name, "success", fmt.Sprintf("ok=%d fail=%d", succeeded, failed))
	writeJSON(w, http.StatusOK, map[string]any{
		"results":      results,
		"succeeded":    succeeded,
		"failed":       failed,
		"sync_targets": targets,
	})
}

// handleReceiveSyncedCert runs on an Agent node to idempotently store/update a certificate pushed by Master
// and reload the local web server so bound sites pick up the new certificate without changing cert_id.
func (m *Module) handleReceiveSyncedCert(w http.ResponseWriter, r *http.Request) {
	var req SyncCertPayload
	if err := json.NewDecoder(http.MaxBytesReader(w, r.Body, 256*1024)).Decode(&req); err != nil {
		writeErr(w, http.StatusBadRequest, "INVALID_JSON", "请求格式无效")
		return
	}
	req.SyncSourceKey = strings.TrimSpace(req.SyncSourceKey)
	if req.SyncSourceKey == "" {
		writeErr(w, http.StatusBadRequest, "MISSING_SYNC_KEY", "缺少同步来源标识")
		return
	}
	meta, err := ParseAndValidatePair([]byte(req.CertPEM), []byte(req.KeyPEM))
	if err != nil {
		writeErr(w, http.StatusBadRequest, "INVALID_CERT_PAIR", err.Error())
		return
	}

	name := strings.TrimSpace(req.Name)
	if name == "" && len(meta.Domains) > 0 {
		name = meta.Domains[0]
	}

	var rec *store.Certificate
	existing, findErr := m.store.GetCertificateBySyncSourceKey(r.Context(), req.SyncSourceKey)
	if findErr == nil && existing != nil {
		certPath, keyPath, err := SaveCertFiles(m.certsDir(), existing.ID, []byte(req.CertPEM), []byte(req.KeyPEM))
		if err != nil {
			writeErr(w, http.StatusInternalServerError, "SAVE_CERT_FAILED", err.Error())
			return
		}
		existing.Name = name
		existing.Domains = meta.Domains
		existing.CertPath = certPath
		existing.KeyPath = keyPath
		existing.Issuer = meta.Issuer
		existing.NotBefore = meta.NotBefore
		existing.NotAfter = meta.NotAfter
		if err := m.store.UpdateCertificateContent(r.Context(), existing); err != nil {
			writeErr(w, http.StatusInternalServerError, "DB_ERROR", err.Error())
			return
		}
		rec = existing
	} else {
		created, err := m.store.CreateCertificate(r.Context(), &store.Certificate{
			Name:          name,
			Domains:       meta.Domains,
			Source:        "synced",
			ChallengeType: "none",
			Issuer:        meta.Issuer,
			NotBefore:     meta.NotBefore,
			NotAfter:      meta.NotAfter,
			AutoRenew:     false,
			SyncSourceKey: req.SyncSourceKey,
		})
		if err != nil {
			writeErr(w, http.StatusInternalServerError, "DB_ERROR", err.Error())
			return
		}
		certPath, keyPath, err := SaveCertFiles(m.certsDir(), created.ID, []byte(req.CertPEM), []byte(req.KeyPEM))
		if err != nil {
			_ = m.store.DeleteCertificate(r.Context(), created.ID)
			writeErr(w, http.StatusInternalServerError, "SAVE_CERT_FAILED", err.Error())
			return
		}
		created.CertPath = certPath
		created.KeyPath = keyPath
		if err := m.store.UpdateCertificateFilesAndValidity(r.Context(), created); err != nil {
			writeErr(w, http.StatusInternalServerError, "DB_ERROR", err.Error())
			return
		}
		rec = created
	}

	reloaded := false
	reloadErr := ""
	if m.reloadWebServer != nil {
		if rErr := m.reloadWebServer(); rErr != nil {
			reloadErr = rErr.Error()
		} else {
			reloaded = true
		}
	}

	m.audit(r, "cert.sync_receive", rec.Name, "success", req.SyncSourceKey)
	writeJSON(w, http.StatusOK, map[string]any{
		"item":         rec,
		"reloaded":     reloaded,
		"reload_error": reloadErr,
	})
}

// AutoSyncCertificate pushes a certificate to all targets configured with auto_sync=true.
// Used by both in-process renewal tasks and the `/_cli/certs/{id}/auto-sync` CLI hook.
func (m *Module) AutoSyncCertificate(ctx context.Context, certID int64) ([]CertSyncResult, error) {
	return m.SyncCertificateToAutoTargets(ctx, nil, certID, nil)
}

// AutoSyncCertAny satisfies the untyped CLI hook interface in CoreServer without importing cert.
func (m *Module) AutoSyncCertAny(ctx context.Context, certID int64) (any, error) {
	return m.AutoSyncCertificate(ctx, certID)
}

func (m *Module) SyncCertificateToAutoTargets(ctx context.Context, origReq *http.Request, certID int64, logOut io.Writer) ([]CertSyncResult, error) {
	if m.cfg.Node.Role != "master" {
		return nil, nil
	}
	targets, err := m.store.ListCertSyncTargets(ctx, certID)
	if err != nil || len(targets) == 0 {
		return nil, err
	}
	var nodeIDs []string
	for _, t := range targets {
		if t.AutoSync {
			nodeIDs = append(nodeIDs, t.NodeID)
		}
	}
	if len(nodeIDs) == 0 {
		return nil, nil
	}
	c, err := m.store.GetCertificate(ctx, certID)
	if err != nil {
		return nil, err
	}
	if logOut != nil {
		fmt.Fprintf(logOut, "Auto-syncing certificate #%d (%s) to %d target node(s)...\n", c.ID, c.Name, len(nodeIDs))
	}
	return m.pushCertificateToNodes(ctx, origReq, c, nodeIDs, nil, logOut)
}

func (m *Module) pushCertificateToNodes(
	ctx context.Context,
	origReq *http.Request,
	c *store.Certificate,
	nodeIDs []string,
	autoSyncOverride *bool,
	logOut io.Writer,
) ([]CertSyncResult, error) {
	if m.remoteDispatch == nil {
		return nil, errors.New("节点分发通道未初始化")
	}
	certPEM, err := os.ReadFile(c.CertPath)
	if err != nil {
		return nil, fmt.Errorf("读取证书文件失败: %w", err)
	}
	keyPEM, err := os.ReadFile(c.KeyPath)
	if err != nil {
		return nil, fmt.Errorf("读取私钥文件失败: %w", err)
	}

	payload := SyncCertPayload{
		SyncSourceKey: masterSyncSourceKey(c.ID),
		Name:          c.Name,
		CertPEM:       string(certPEM),
		KeyPEM:        string(keyPEM),
	}

	results := make([]CertSyncResult, len(nodeIDs))
	var wg sync.WaitGroup
	for i, nid := range nodeIDs {
		wg.Add(1)
		go func(idx int, nodeID string) {
			defer wg.Done()
			res := CertSyncResult{NodeID: nodeID}
			apiPath := fmt.Sprintf("/api/v1/nodes/%s/certs/sync-receive", nodeID)
			code, respBytes, dispErr := m.remoteDispatch(ctx, origReq, nodeID, http.MethodPost, apiPath, payload)
			if dispErr != nil {
				res.Status = "failed"
				res.Error = dispErr.Error()
			} else if code < 200 || code >= 300 {
				res.Status = "failed"
				res.Error = extractRemoteErrorMessage(respBytes, code)
			} else {
				var parsed struct {
					Item struct {
						ID int64 `json:"id"`
					} `json:"item"`
					Reloaded    bool   `json:"reloaded"`
					ReloadError string `json:"reload_error"`
				}
				_ = json.Unmarshal(respBytes, &parsed)
				res.Status = "success"
				res.RemoteCertID = parsed.Item.ID
				res.Reloaded = parsed.Reloaded
				if parsed.ReloadError != "" {
					res.Error = "证书已更新，但重载 Web 服务失败: " + parsed.ReloadError
				}
			}
			_ = m.store.UpsertCertSyncTargetResult(ctx, c.ID, nodeID, autoSyncOverride, res.RemoteCertID, res.Status, res.Error)
			results[idx] = res
		}(i, nid)
	}
	wg.Wait()

	if logOut != nil {
		for _, res := range results {
			if res.Status == "success" {
				fmt.Fprintf(logOut, "  [OK] node=%s remote_cert_id=%d reloaded=%v\n", res.NodeID, res.RemoteCertID, res.Reloaded)
			} else {
				fmt.Fprintf(logOut, "  [FAIL] node=%s err=%s\n", res.NodeID, res.Error)
			}
		}
	}
	return results, nil
}

func cleanNodeIDs(in []string) []string {
	seen := make(map[string]bool)
	var out []string
	for _, raw := range in {
		id := strings.TrimSpace(raw)
		if id == "" || id == "local" || seen[id] {
			continue
		}
		seen[id] = true
		out = append(out, id)
	}
	return out
}

func extractRemoteErrorMessage(body []byte, statusCode int) string {
	var parsed struct {
		Error struct {
			Message string `json:"message"`
		} `json:"error"`
	}
	if err := json.Unmarshal(body, &parsed); err == nil && strings.TrimSpace(parsed.Error.Message) != "" {
		return parsed.Error.Message
	}
	msg := strings.TrimSpace(string(body))
	if msg != "" && len(msg) <= 200 {
		return msg
	}
	return fmt.Sprintf("远程节点返回 HTTP %d", statusCode)
}
