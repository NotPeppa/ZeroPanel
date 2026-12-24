package cert

import (
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"time"

	"github.com/NotPeppa/ZeroPanel/internal/config"
	"github.com/NotPeppa/ZeroPanel/internal/ipc"
	"github.com/NotPeppa/ZeroPanel/internal/security"
	"github.com/NotPeppa/ZeroPanel/internal/store"
	"github.com/NotPeppa/ZeroPanel/internal/system"
	"github.com/NotPeppa/ZeroPanel/internal/task"
)

type Module struct {
	cfg             *config.Config
	store           *store.Store
	sealBox         *security.SealBox
	tasks           *task.Manager
	reloadWebServer func() error
	remoteDispatch  RemoteDispatchFunc
}

func New(cfg *config.Config, st *store.Store, sealBox *security.SealBox, tasks *task.Manager, reloadWebServer func() error) *Module {
	return &Module{
		cfg:             cfg,
		store:           st,
		sealBox:         sealBox,
		tasks:           tasks,
		reloadWebServer: reloadWebServer,
	}
}

func (m *Module) ID() string                                { return "cert" }
func (m *Module) Name() string                              { return "证书管理" }
func (m *Module) Available(p system.Platform) (bool, string) { return true, "" }
func (m *Module) Start(ctx context.Context) error {
	return os.MkdirAll(m.acmeWebroot(), 0o755)
}
func (m *Module) Stop(ctx context.Context) error { return nil }

func (m *Module) acmeWebroot() string {
	return filepath.Join(m.cfg.Paths.DataDir, "acme-webroot")
}

func (m *Module) certsDir() string {
	return filepath.Join(m.cfg.Paths.DataDir, "certs")
}

func (m *Module) Register(mux *http.ServeMux) {
	// Certificates
	mux.HandleFunc("GET /api/v1/nodes/{node}/certs", m.handleListCerts)
	mux.HandleFunc("POST /api/v1/nodes/{node}/certs/import", m.handleImportCert)
	mux.HandleFunc("POST /api/v1/nodes/{node}/certs/self-signed", m.handleCreateSelfSigned)
	mux.HandleFunc("POST /api/v1/nodes/{node}/certs/acme", m.handleApplyACME)
	mux.HandleFunc("PUT /api/v1/nodes/{node}/certs/{id}/content", m.handleUpdateCertContent)
	mux.HandleFunc("POST /api/v1/nodes/{node}/certs/{id}/renew", m.handleRenewCert)
	mux.HandleFunc("PUT /api/v1/nodes/{node}/certs/{id}/sync-targets", m.handleSetSyncTargets)
	mux.HandleFunc("POST /api/v1/nodes/{node}/certs/{id}/sync", m.handleSyncCertToNodes)
	mux.HandleFunc("POST /api/v1/nodes/{node}/certs/sync-receive", m.handleReceiveSyncedCert)
	mux.HandleFunc("DELETE /api/v1/nodes/{node}/certs/{id}", m.handleDeleteCert)

	// DNS API Credentials (encrypted via SealBox)
	mux.HandleFunc("GET /api/v1/nodes/{node}/dns-accounts", m.handleListDNSAccounts)
	mux.HandleFunc("POST /api/v1/nodes/{node}/dns-accounts", m.handleCreateDNSAccount)
	mux.HandleFunc("DELETE /api/v1/nodes/{node}/dns-accounts/{id}", m.handleDeleteDNSAccount)
}

func (m *Module) handleListCerts(w http.ResponseWriter, r *http.Request) {
	list, err := m.store.ListCertificates(r.Context())
	if err != nil {
		writeErr(w, http.StatusInternalServerError, "DB_ERROR", err.Error())
		return
	}
	syncMap, _ := m.store.ListAllCertSyncTargets(r.Context())
	type certView struct {
		store.Certificate
		DaysLeft    int                    `json:"days_left"`
		SyncTargets []store.CertSyncTarget `json:"sync_targets,omitempty"`
	}
	out := make([]certView, 0, len(list))
	for _, c := range list {
		days := int(time.Until(c.NotAfter).Hours() / 24)
		out = append(out, certView{
			Certificate: c,
			DaysLeft:    days,
			SyncTargets: syncMap[c.ID],
		})
	}
	writeJSON(w, http.StatusOK, map[string]any{"items": out})
}

func (m *Module) handleImportCert(w http.ResponseWriter, r *http.Request) {
	var req struct {
		Name    string `json:"name"`
		CertPEM string `json:"cert_pem"`
		KeyPEM  string `json:"key_pem"`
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
	name := strings.TrimSpace(req.Name)
	if name == "" && len(meta.Domains) > 0 {
		name = meta.Domains[0]
	}

	rec, err := m.store.CreateCertificate(r.Context(), &store.Certificate{
		Name:          name,
		Domains:       meta.Domains,
		Source:        "custom",
		ChallengeType: "none",
		Issuer:        meta.Issuer,
		NotBefore:     meta.NotBefore,
		NotAfter:      meta.NotAfter,
		AutoRenew:     false,
	})
	if err != nil {
		writeErr(w, http.StatusInternalServerError, "DB_ERROR", err.Error())
		return
	}

	certPath, keyPath, err := SaveCertFiles(m.certsDir(), rec.ID, []byte(req.CertPEM), []byte(req.KeyPEM))
	if err != nil {
		_ = m.store.DeleteCertificate(r.Context(), rec.ID)
		writeErr(w, http.StatusInternalServerError, "SAVE_CERT_FAILED", err.Error())
		return
	}
	rec.CertPath = certPath
	rec.KeyPath = keyPath
	_ = m.store.UpdateCertificateFilesAndValidity(r.Context(), rec)

	m.audit(r, "cert.import", name, "success", strings.Join(meta.Domains, ","))
	writeJSON(w, http.StatusCreated, map[string]any{"item": rec})
}

func (m *Module) handleCreateSelfSigned(w http.ResponseWriter, r *http.Request) {
	var req struct {
		Name    string   `json:"name"`
		Domains []string `json:"domains"`
	}
	if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
		writeErr(w, http.StatusBadRequest, "INVALID_JSON", "请求格式无效")
		return
	}
	domains := cleanDomains(req.Domains)
	if len(domains) == 0 {
		writeErr(w, http.StatusBadRequest, "MISSING_DOMAINS", "请至少填写一个域名")
		return
	}

	certPEM, keyPEM, meta, err := GenerateSelfSignedPair(domains)
	if err != nil {
		writeErr(w, http.StatusBadRequest, "GEN_CERT_FAILED", err.Error())
		return
	}
	name := strings.TrimSpace(req.Name)
	if name == "" {
		name = domains[0] + " (自签)"
	}

	rec, err := m.store.CreateCertificate(r.Context(), &store.Certificate{
		Name:          name,
		Domains:       domains,
		Source:        "self-signed",
		ChallengeType: "none",
		Issuer:        meta.Issuer,
		NotBefore:     meta.NotBefore,
		NotAfter:      meta.NotAfter,
		AutoRenew:     false,
	})
	if err != nil {
		writeErr(w, http.StatusInternalServerError, "DB_ERROR", err.Error())
		return
	}
	certPath, keyPath, err := SaveCertFiles(m.certsDir(), rec.ID, certPEM, keyPEM)
	if err != nil {
		_ = m.store.DeleteCertificate(r.Context(), rec.ID)
		writeErr(w, http.StatusInternalServerError, "SAVE_CERT_FAILED", err.Error())
		return
	}
	rec.CertPath = certPath
	rec.KeyPath = keyPath
	_ = m.store.UpdateCertificateFilesAndValidity(r.Context(), rec)

	m.audit(r, "cert.self_signed", name, "success", strings.Join(domains, ","))
	writeJSON(w, http.StatusCreated, map[string]any{"item": rec})
}

func (m *Module) handleApplyACME(w http.ResponseWriter, r *http.Request) {
	var req struct {
		Name          string   `json:"name"`
		Domains       []string `json:"domains"`
		Email         string   `json:"email"`
		ChallengeType string   `json:"challenge_type"` // "http-01" | "dns-01"
		DNSAccountID  int64    `json:"dns_account_id"`
		Staging       bool     `json:"staging"`
		DirectoryURL  string   `json:"directory_url"`
	}
	if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
		writeErr(w, http.StatusBadRequest, "INVALID_JSON", "请求格式无效")
		return
	}
	domains := cleanDomains(req.Domains)
	if len(domains) == 0 || strings.TrimSpace(req.Email) == "" {
		writeErr(w, http.StatusBadRequest, "MISSING_PARAMS", "域名列表与 ACME 通知邮箱不能为空")
		return
	}
	for _, d := range domains {
		if strings.HasPrefix(d, "*.") && req.ChallengeType != "dns-01" {
			writeErr(w, http.StatusBadRequest, "WILDCARD_REQUIRES_DNS01", "泛域名证书 (*.domain) 必须使用 DNS-01 验证方式")
			return
		}
	}
	if req.ChallengeType == "" {
		req.ChallengeType = "http-01"
	}

	var dnsProv string
	var dnsCreds []byte
	if req.ChallengeType == "dns-01" {
		acc, err := m.store.GetDNSAccount(r.Context(), req.DNSAccountID)
		if err != nil {
			writeErr(w, http.StatusBadRequest, "DNS_ACCOUNT_NOT_FOUND", "请选择有效的 DNS API 账户")
			return
		}
		dnsProv = acc.Provider
		dnsCreds, err = m.sealBox.Decrypt("dns_cred", acc.CredentialsEnc)
		if err != nil {
			writeErr(w, http.StatusInternalServerError, "DECRYPT_FAILED", err.Error())
			return
		}
	}

	dirURL := strings.TrimSpace(req.DirectoryURL)
	if dirURL == "" {
		if req.Staging {
			dirURL = LetsEncryptStagingURL
		} else {
			dirURL = LetsEncryptProdURL
		}
	}
	name := strings.TrimSpace(req.Name)
	if name == "" {
		name = domains[0]
	}

	actor, ip := m.actorIP(r)
	tRec, err := m.tasks.Submit(r.Context(), "cert.issue_acme", "acme:"+domains[0], actor, func(ctx context.Context, logOut io.Writer, setProgress func(int)) error {
		fmt.Fprintf(logOut, "Starting ACME certificate request for %v via %s (%s)...\n", domains, req.ChallengeType, dirURL)
		setProgress(20)
		certPEM, keyPEM, acctKeyPEM, meta, err := ObtainACMECert(ACMERequest{
			Domains:       domains,
			Email:         req.Email,
			DirectoryURL:  dirURL,
			ChallengeType: req.ChallengeType,
			ACMEWebroot:   m.acmeWebroot(),
			DNSProvider:   dnsProv,
			DNSCredsJSON:  dnsCreds,
		})
		if err != nil {
			_ = m.store.WriteAudit(ctx, actor, ip, "cert.acme", name, "failed", err.Error())
			return err
		}
		setProgress(80)

		acctEnc, _ := m.sealBox.Encrypt("acme_acct", acctKeyPEM)
		created, err := m.store.CreateCertificate(ctx, &store.Certificate{
			Name:            name,
			Domains:         domains,
			Source:          "acme",
			ChallengeType:   req.ChallengeType,
			DNSAccountID:    req.DNSAccountID,
			ACMEEmail:       req.Email,
			ACMEDirectory:   dirURL,
			AcctKeyEnc:      acctEnc,
			Issuer:          meta.Issuer,
			NotBefore:       meta.NotBefore,
			NotAfter:        meta.NotAfter,
			AutoRenew:       true,
			LastRenewStatus: "success",
		})
		if err != nil {
			return err
		}
		certPath, keyPath, err := SaveCertFiles(m.certsDir(), created.ID, certPEM, keyPEM)
		if err != nil {
			return err
		}
		created.CertPath = certPath
		created.KeyPath = keyPath
		if err := m.store.UpdateCertificateFilesAndValidity(ctx, created); err != nil {
			return err
		}
		fmt.Fprintf(logOut, "Certificate #%d issued! Issuer=%s Expires=%s\n", created.ID, meta.Issuer, meta.NotAfter.Format(time.RFC3339))
		_ = m.store.WriteAudit(ctx, actor, ip, "cert.acme", name, "success", strings.Join(domains, ","))
		return nil
	})
	if err != nil {
		writeErr(w, http.StatusInternalServerError, "TASK_SUBMIT_FAILED", err.Error())
		return
	}
	// §12: Long-running operations return 202 { "task_id": "..." }
	writeJSON(w, http.StatusAccepted, map[string]any{"task_id": tRec.ID})
}

func (m *Module) handleRenewCert(w http.ResponseWriter, r *http.Request) {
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
	if c.Source != "acme" {
		writeErr(w, http.StatusBadRequest, "NOT_ACME_CERT", "仅 ACME 签发的证书支持自动续期")
		return
	}

	actor, ip := m.actorIP(r)
	tRec, err := m.tasks.Submit(r.Context(), "cert.renew", fmt.Sprintf("cert:%d", id), actor, func(ctx context.Context, logOut io.Writer, setProgress func(int)) error {
		fmt.Fprintf(logOut, "Renewing ACME certificate #%d (%s)...\n", c.ID, c.Name)
		setProgress(30)
		if err := RenewSingleCertificate(ctx, m.store, m.sealBox, c, m.acmeWebroot(), m.certsDir()); err != nil {
			c.LastRenewStatus = "failed"
			c.LastRenewError = err.Error()
			_ = m.store.UpdateCertificateFilesAndValidity(ctx, c)
			_ = m.store.WriteAudit(ctx, actor, ip, "cert.renew", c.Name, "failed", err.Error())
			return err
		}
		if m.reloadWebServer != nil {
			_ = m.reloadWebServer()
		}
		_, _ = m.SyncCertificateToAutoTargets(ctx, nil, c.ID, logOut)
		_ = m.store.WriteAudit(ctx, actor, ip, "cert.renew", c.Name, "success", "")
		return nil
	})
	if err != nil {
		writeErr(w, http.StatusInternalServerError, "TASK_SUBMIT_FAILED", err.Error())
		return
	}
	writeJSON(w, http.StatusAccepted, map[string]any{"task_id": tRec.ID})
}

func (m *Module) handleDeleteCert(w http.ResponseWriter, r *http.Request) {
	id, err := strconv.ParseInt(r.PathValue("id"), 10, 64)
	if err != nil {
		writeErr(w, http.StatusBadRequest, "INVALID_ID", "无效证书 ID")
		return
	}
	inUse, err := m.store.CountSitesUsingCert(r.Context(), id)
	if err != nil {
		writeErr(w, http.StatusInternalServerError, "DB_ERROR", err.Error())
		return
	}
	if inUse > 0 {
		writeErr(w, http.StatusConflict, "CERT_IN_USE", fmt.Sprintf("该证书正被 %d 个网站引用，请先解除站点关联后再删除", inUse))
		return
	}
	if err := m.store.DeleteCertificate(r.Context(), id); err != nil {
		writeErr(w, http.StatusNotFound, "CERT_NOT_FOUND", "证书不存在")
		return
	}
	_ = os.RemoveAll(filepath.Join(m.certsDir(), strconv.FormatInt(id, 10)))
	m.audit(r, "cert.delete", strconv.FormatInt(id, 10), "success", "")
	writeJSON(w, http.StatusOK, map[string]any{"deleted": true})
}

// --- DNS Accounts ---

func (m *Module) handleListDNSAccounts(w http.ResponseWriter, r *http.Request) {
	items, err := m.store.ListDNSAccounts(r.Context())
	if err != nil {
		writeErr(w, http.StatusInternalServerError, "DB_ERROR", err.Error())
		return
	}
	if items == nil {
		items = []store.DNSAccount{}
	}
	writeJSON(w, http.StatusOK, map[string]any{"items": items})
}

func (m *Module) handleCreateDNSAccount(w http.ResponseWriter, r *http.Request) {
	var req struct {
		Name        string            `json:"name"`
		Provider    string            `json:"provider"`
		Credentials map[string]string `json:"credentials"`
	}
	if err := json.NewDecoder(http.MaxBytesReader(w, r.Body, 16384)).Decode(&req); err != nil {
		writeErr(w, http.StatusBadRequest, "INVALID_JSON", "请求格式无效")
		return
	}
	req.Name = strings.TrimSpace(req.Name)
	req.Provider = strings.ToLower(strings.TrimSpace(req.Provider))
	if req.Name == "" || req.Provider == "" || len(req.Credentials) == 0 {
		writeErr(w, http.StatusBadRequest, "MISSING_PARAMS", "名称、服务商与凭据字段不能为空")
		return
	}
	rawCreds, _ := json.Marshal(req.Credentials)
	if _, err := buildDNSProvider(req.Provider, rawCreds); err != nil {
		writeErr(w, http.StatusBadRequest, "INVALID_DNS_CREDS", err.Error())
		return
	}
	enc, err := m.sealBox.Encrypt("dns_cred", rawCreds)
	if err != nil {
		writeErr(w, http.StatusInternalServerError, "ENCRYPT_FAILED", err.Error())
		return
	}
	acc, err := m.store.CreateDNSAccount(r.Context(), req.Name, req.Provider, enc)
	if err != nil {
		writeErr(w, http.StatusInternalServerError, "DB_ERROR", err.Error())
		return
	}
	m.audit(r, "cert.create_dns_account", req.Name, "success", "provider="+req.Provider)
	writeJSON(w, http.StatusCreated, map[string]any{"item": acc})
}

func (m *Module) handleDeleteDNSAccount(w http.ResponseWriter, r *http.Request) {
	id, err := strconv.ParseInt(r.PathValue("id"), 10, 64)
	if err != nil {
		writeErr(w, http.StatusBadRequest, "INVALID_ID", "无效 ID")
		return
	}
	if err := m.store.DeleteDNSAccount(r.Context(), id); err != nil {
		writeErr(w, http.StatusNotFound, "NOT_FOUND", "DNS 账户不存在")
		return
	}
	m.audit(r, "cert.delete_dns_account", strconv.FormatInt(id, 10), "success", "")
	writeJSON(w, http.StatusOK, map[string]any{"deleted": true})
}

func cleanDomains(in []string) []string {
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
