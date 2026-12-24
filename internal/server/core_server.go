package server

import (
	"context"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"log/slog"
	"net"
	"net/http"
	"os"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/NotPeppa/ZeroPanel/internal/auth"
	"github.com/NotPeppa/ZeroPanel/internal/config"
	"github.com/NotPeppa/ZeroPanel/internal/ipc"
	"github.com/NotPeppa/ZeroPanel/internal/mcp"
	"github.com/NotPeppa/ZeroPanel/internal/module"
	"github.com/NotPeppa/ZeroPanel/internal/node"
	"github.com/NotPeppa/ZeroPanel/internal/notify"
	"github.com/NotPeppa/ZeroPanel/internal/security"
	"github.com/NotPeppa/ZeroPanel/internal/store"
	"github.com/NotPeppa/ZeroPanel/internal/system"
	"github.com/NotPeppa/ZeroPanel/internal/task"
	"github.com/NotPeppa/ZeroPanel/internal/version"
)

func ClaimsFromContext(ctx context.Context) (*ipc.IdentityClaims, bool) {
	return ipc.ClaimsFromContext(ctx)
}

type Options struct {
	ConfigPath         string
	Config             *config.Config
	Store              *store.Store
	SealBox            *security.SealBox
	Notify             *notify.Engine
	Auth               *auth.Service
	Issuer             *ipc.TokenIssuer
	Verifier           *ipc.TokenVerifier
	Platform           system.Platform
	Tasks              *task.Manager
	Modules            []module.Module
	Logger             *slog.Logger
	StartedAt          time.Time
	GatewayUID         uint32
	GatewayPIDFunc     func() int
	ReloadGatewayFunc  func(newCfg *config.Config) error
	DisconnectNodeFunc func(nodeID string)
	RollbackTimeout    time.Duration
	AllowSameUIDAdmin  bool // Enabled only in unprivileged dev/test mode when core itself is not UID 0
}

type CoreServer struct {
	opts     Options
	mux      *http.ServeMux
	settings *PanelSettingsCoordinator
	notify   *notify.Engine
	oidc     *auth.OIDCManager

	nodesMu       sync.RWMutex
	onlineNodes   map[string]time.Time
	nodeTelemetry map[string]node.AgentTelemetrySnapshot

	localAddrMu   sync.Mutex
	localAddrHost string
	localAddrIP   string
	localAddrExp  time.Time

	websiteMonitorWake chan struct{}

	tunnelNonceMu sync.Mutex
	tunnelNonces  map[string]int64
}

func NewCoreServer(opts Options) *CoreServer {
	sb := opts.SealBox
	if sb == nil && opts.Config != nil && opts.Config.SecretKeyPath() != "" {
		if mk, err := security.LoadOrCreateSecretKey(opts.Config.SecretKeyPath()); err == nil {
			sb, _ = security.NewSealBox(mk)
		}
	}
	opts.SealBox = sb
	ntf := opts.Notify
	if ntf == nil && opts.Store != nil {
		ntf = notify.NewEngine(opts.Store, sb, notify.Hooks{})
	}
	s := &CoreServer{
		opts:               opts,
		mux:                http.NewServeMux(),
		notify:             ntf,
		oidc:               auth.NewOIDCManager(opts.Store, sb),
		onlineNodes:        make(map[string]time.Time),
		nodeTelemetry:      make(map[string]node.AgentTelemetrySnapshot),
		tunnelNonces:       make(map[string]int64),
		websiteMonitorWake: make(chan struct{}, 1),
	}
	s.settings = NewPanelSettingsCoordinator(
		opts.ConfigPath,
		opts.Config,
		opts.ReloadGatewayFunc,
		opts.RollbackTimeout,
		func(actor, ip, detail string) {
			_ = opts.Store.WriteAudit(context.Background(), actor, ip, "settings.rollback", "panel", "success", detail)
		},
	)
	s.registerRoutes()
	return s
}

func (s *CoreServer) HTTPServer() *http.Server {
	return &http.Server{
		Handler: s.peerGuardMiddleware(s.mux),
		ConnContext: func(ctx context.Context, c net.Conn) context.Context {
			if cred, err := ipc.ExtractPeerCred(c); err == nil {
				return ipc.WithPeerCred(ctx, cred)
			}
			return ctx
		},
		ReadHeaderTimeout: 10 * time.Second,
	}
}

type callerKind int

const (
	callerForbidden callerKind = iota
	callerRootCLI
	callerGateway
)

func (s *CoreServer) classifyCaller(r *http.Request) callerKind {
	cred, ok := ipc.PeerCredFromContext(r.Context())
	if !ok {
		return callerForbidden
	}
	peerHeader := r.Header.Get(ipc.HeaderPeerRole)

	if cred.UID == 0 {
		if peerHeader == "gateway" && s.opts.GatewayUID == 0 {
			return callerGateway
		}
		return callerRootCLI
	}
	if s.opts.AllowSameUIDAdmin && cred.UID == uint32(os.Geteuid()) && peerHeader != "gateway" {
		return callerRootCLI
	}
	if cred.UID == s.opts.GatewayUID {
		return callerGateway
	}
	return callerForbidden
}

func (s *CoreServer) peerGuardMiddleware(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		kind := s.classifyCaller(r)
		if kind == callerForbidden {
			WriteError(w, http.StatusForbidden, "PEER_FORBIDDEN", "caller UID is not permitted on core.sock", nil)
			return
		}
		if strings.HasPrefix(r.URL.Path, "/_cli/") && kind != callerRootCLI {
			WriteError(w, http.StatusForbidden, "ROOT_REQUIRED", "CLI management endpoints require local root peer credentials", nil)
			return
		}
		next.ServeHTTP(w, r)
	})
}

func (s *CoreServer) requireIdentityToken(next http.HandlerFunc) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		tok := r.Header.Get(ipc.HeaderIdentityToken)
		if tok == "" {
			WriteError(w, http.StatusUnauthorized, "MISSING_IDENTITY_TOKEN", "missing internal identity token", nil)
			return
		}
		claims, err := s.opts.Verifier.Verify(tok, r.Method, r.URL.Path, time.Now())
		if err != nil {
			s.opts.Logger.Warn("identity token rejected", "path", r.URL.Path, "err", err)
			WriteError(w, http.StatusUnauthorized, "INVALID_IDENTITY_TOKEN", err.Error(), nil)
			return
		}
		ctx := ipc.WithClaims(r.Context(), claims)
		next(w, r.WithContext(ctx))
	}
}

// requireReverified enforces §5.2 Rule 5: sensitive actions require secondary verification within the last 10 minutes.
func (s *CoreServer) requireReverified(next http.HandlerFunc) http.HandlerFunc {
	return s.requireIdentityToken(func(w http.ResponseWriter, r *http.Request) {
		claims, _ := ClaimsFromContext(r.Context())
		if !claims.Reverified && !s.opts.Auth.IsSessionRecentlyReverified(r.Context(), claims.SessionID, time.Now()) {
			WriteError(w, http.StatusForbidden, "REVERIFY_REQUIRED", "该敏感操作需要先完成二次验证（验证后 10 分钟内免重复输入）", nil)
			return
		}
		next(w, r.WithContext(r.Context()))
	})
}

func (s *CoreServer) registerRoutes() {
	s.registerWebsiteMonitorRoutes()

	// Internal health & local root CLI endpoints
	s.mux.HandleFunc("GET /_health", s.handleHealth)
	s.mux.HandleFunc("GET /_cli/status", s.handleCLIStatus)
	s.mux.HandleFunc("POST /_cli/passwd", s.handleCLIPasswd)
	s.mux.HandleFunc("POST /_cli/username", s.handleCLIUsername)
	s.mux.HandleFunc("POST /_cli/2fa-off", s.handleCLI2FAOff)
	s.mux.HandleFunc("POST /_cli/oidc-off", s.handleCLIOIDCOff)
	s.mux.HandleFunc("POST /_cli/whitelist-clear", s.handleCLIWhitelistClear)
	s.mux.HandleFunc("POST /_cli/certs/{id}/auto-sync", s.handleCLICertAutoSync)

	// Gateway auth subrequest & internal tunnel verification endpoints (§5.2 & §15.2)
	s.mux.HandleFunc("POST /_auth/check", s.handleAuthCheck)
	s.mux.HandleFunc("POST /_internal/nodes/authorize", s.handleInternalAuthorizeNode)
	s.mux.HandleFunc("POST /_internal/nodes/challenge", s.handleInternalMasterChallenge)
	s.mux.HandleFunc("POST /_internal/nodes/heartbeat", s.handleInternalHeartbeatNode)
	s.mux.HandleFunc("GET /_internal/agent/telemetry", s.handleInternalAgentTelemetry)

	// Public session, OIDC SSO & agent enrollment endpoints proxied from Gateway
	s.mux.HandleFunc("GET /api/v1/auth/providers", s.handleAuthProviders)
	s.mux.HandleFunc("POST /api/v1/auth/login", s.handleLogin)
	s.mux.HandleFunc("POST /api/v1/auth/logout", s.handleLogout)
	s.mux.HandleFunc("GET /api/v1/auth/oidc/start", s.handleOIDCStart)
	s.mux.HandleFunc("GET /api/v1/auth/oidc/callback", s.handleOIDCCallback)
	s.mux.HandleFunc("POST /api/v1/nodes/enroll", s.handleEnrollNode)

	// Authenticated identity & step-up verification
	s.mux.HandleFunc("GET /api/v1/auth/me", s.requireIdentityToken(s.handleMe))
	s.mux.HandleFunc("POST /api/v1/auth/reverify", s.requireIdentityToken(s.handleReverify))
	s.mux.HandleFunc("POST /api/v1/auth/username", s.requireReverified(s.handleChangeUsername))
	s.mux.HandleFunc("POST /api/v1/auth/password", s.requireReverified(s.handleChangePassword))

	// 2FA (TOTP + recovery codes) & OIDC Single Sign-On
	s.mux.HandleFunc("GET /api/v1/security/2fa/status", s.requireIdentityToken(s.handle2FAStatus))
	s.mux.HandleFunc("POST /api/v1/security/2fa/setup", s.requireReverified(s.handle2FASetup))
	s.mux.HandleFunc("POST /api/v1/security/2fa/enable", s.requireReverified(s.handle2FAEnable))
	s.mux.HandleFunc("POST /api/v1/security/2fa/disable", s.requireReverified(s.handle2FADisable))
	s.mux.HandleFunc("GET /api/v1/security/oidc/config", s.requireIdentityToken(s.handleGetOIDCConfig))
	s.mux.HandleFunc("POST /api/v1/security/oidc/config", s.requireReverified(s.handleSaveOIDCConfig))
	s.mux.HandleFunc("POST /api/v1/security/oidc/test", s.requireIdentityToken(s.handleTestOIDCConfig))

	// Session management & revocation
	s.mux.HandleFunc("GET /api/v1/sessions", s.requireIdentityToken(s.handleListSessions))
	s.mux.HandleFunc("DELETE /api/v1/sessions/{id}", s.requireReverified(s.handleRevokeSession))
	s.mux.HandleFunc("POST /api/v1/sessions/revoke-others", s.requireReverified(s.handleRevokeOtherSessions))

	// API Keys & Native Model Context Protocol (MCP) Server
	mcpSrv := s.newMCPServer()
	s.mux.HandleFunc("POST /_cli/mcp", mcpSrv.ServeHTTP)
	s.mux.HandleFunc("/api/v1/mcp", s.requireIdentityToken(mcpSrv.ServeHTTP))
	s.mux.HandleFunc("GET /api/v1/api-keys", s.requireIdentityToken(s.handleListAPIKeys))
	s.mux.HandleFunc("POST /api/v1/api-keys", s.requireReverified(s.handleCreateAPIKey))
	s.mux.HandleFunc("DELETE /api/v1/api-keys/{id}", s.requireReverified(s.handleDeleteAPIKey))

	// Panel settings + 60s confirmation / auto-rollback (§10.8)
	s.mux.HandleFunc("GET /api/v1/settings/panel", s.requireIdentityToken(s.handleGetPanelSettings))
	s.mux.HandleFunc("POST /api/v1/settings/panel", s.requireReverified(s.handleUpdatePanelSettings))
	s.mux.HandleFunc("POST /api/v1/settings/panel/confirm", s.requireIdentityToken(s.handleConfirmPanelSettings))
	s.mux.HandleFunc("POST /api/v1/settings/panel/rollback", s.requireIdentityToken(s.handleRollbackPanelSettings))

	// Modules, Async Tasks, Audit logs & Panel Lifecycle (§10.5–§10.7)
	s.mux.HandleFunc("GET /api/v1/modules", s.requireIdentityToken(s.handleModules))
	s.mux.HandleFunc("GET /api/v1/tasks", s.requireIdentityToken(s.handleListTasks))
	s.mux.HandleFunc("GET /api/v1/tasks/{id}", s.requireIdentityToken(s.handleGetTask))
	s.mux.HandleFunc("GET /api/v1/audit", s.requireIdentityToken(s.handleAuditList))

	// Web Terminal shared command snippets
	s.mux.HandleFunc("GET /api/v1/terminal/snippets", s.requireIdentityToken(s.handleGetTerminalSnippets))
	s.mux.HandleFunc("PUT /api/v1/terminal/snippets", s.requireIdentityToken(s.handleSaveTerminalSnippets))
	s.mux.HandleFunc("POST /api/v1/terminal/snippets/reset", s.requireIdentityToken(s.handleResetTerminalSnippets))

	// Notification Channels, Alert Policy & In-App Notification Inbox
	s.mux.HandleFunc("GET /api/v1/notify/channels", s.requireIdentityToken(s.handleListNotifyChannels))
	s.mux.HandleFunc("POST /api/v1/notify/channels", s.requireReverified(s.handleCreateNotifyChannel))
	s.mux.HandleFunc("PUT /api/v1/notify/channels/{id}", s.requireReverified(s.handleUpdateNotifyChannel))
	s.mux.HandleFunc("DELETE /api/v1/notify/channels/{id}", s.requireReverified(s.handleDeleteNotifyChannel))
	s.mux.HandleFunc("POST /api/v1/notify/channels/{id}/test", s.requireIdentityToken(s.handleTestNotifyChannel))
	s.mux.HandleFunc("GET /api/v1/notify/policy", s.requireIdentityToken(s.handleGetAlertPolicy))
	s.mux.HandleFunc("PUT /api/v1/notify/policy", s.requireReverified(s.handleSaveAlertPolicy))
	s.mux.HandleFunc("PUT /api/v1/notify/policy/nodes/{id}", s.requireReverified(s.handleUpsertNodeResourceOverride))
	s.mux.HandleFunc("DELETE /api/v1/notify/policy/nodes/{id}", s.requireReverified(s.handleDeleteNodeResourceOverride))
	s.mux.HandleFunc("GET /api/v1/notify/messages", s.requireIdentityToken(s.handleListNotifications))
	s.mux.HandleFunc("GET /api/v1/notify/unread-count", s.requireIdentityToken(s.handleUnreadNotificationCount))
	s.mux.HandleFunc("POST /api/v1/notify/messages/read", s.requireIdentityToken(s.handleMarkNotificationsRead))
	s.mux.HandleFunc("DELETE /api/v1/notify/messages", s.requireReverified(s.handleClearNotifications))

	s.mux.HandleFunc("GET /api/v1/lifecycle/backups", s.requireIdentityToken(s.handleListBackups))
	s.mux.HandleFunc("POST /api/v1/lifecycle/backups", s.requireReverified(s.handleCreateBackup))
	s.mux.HandleFunc("GET /api/v1/lifecycle/backups/{name}/download", s.requireReverified(s.handleDownloadBackup))
	s.mux.HandleFunc("POST /api/v1/lifecycle/backups/upload", s.requireReverified(s.handleUploadBackup))
	s.mux.HandleFunc("DELETE /api/v1/lifecycle/backups/{name}", s.requireReverified(s.handleDeleteBackup))
	s.mux.HandleFunc("PUT /api/v1/lifecycle/backups/schedule", s.requireReverified(s.handleUpdateBackupSchedule))
	for _, method := range []string{"GET", "PUT", "DELETE"} {
		s.mux.HandleFunc(method+" /api/v1/lifecycle/backups/remote/{target}/profile", s.requireReverified(s.handleBackupProfile))
	}
	s.mux.HandleFunc("POST /api/v1/lifecycle/backups/transport/install", s.requireReverified(s.handleInstallBackupTransport))
	s.mux.HandleFunc("GET /api/v1/lifecycle/backups/remote/{target}/list", s.requireReverified(s.handleRemoteBackups))
	s.mux.HandleFunc("POST /api/v1/lifecycle/backups/remote/{target}/{operation}", s.requireReverified(s.handleRemoteBackups))
	s.mux.HandleFunc("POST /api/v1/lifecycle/backups/restore", s.requireReverified(s.handleRestoreBackup))

	s.mux.HandleFunc("GET /api/v1/lifecycle/update/status", s.requireIdentityToken(s.handleUpdateStatus))
	s.mux.HandleFunc("POST /api/v1/lifecycle/update/check", s.requireIdentityToken(s.handleCheckUpdate))
	s.mux.HandleFunc("POST /api/v1/lifecycle/update/apply", s.requireReverified(s.handleApplyUpdate))
	s.mux.HandleFunc("POST /api/v1/lifecycle/rollback", s.requireReverified(s.handleRollbackVersion))
	s.mux.HandleFunc("POST /api/v1/lifecycle/uninstall", s.requireReverified(s.handleUninstallPanel))

	// Multi-server cluster management endpoints (§15)
	s.mux.HandleFunc("GET /api/v1/nodes", s.requireIdentityToken(s.handleListNodes))
	s.mux.HandleFunc("PUT /api/v1/nodes/{id}/alias", s.requireIdentityToken(s.handleUpdateNodeAlias))
	s.mux.HandleFunc("POST /api/v1/nodes/role", s.requireReverified(s.handleUpdateNodeRole))
	s.mux.HandleFunc("POST /api/v1/nodes/join-tokens", s.requireReverified(s.handleCreateJoinToken))
	s.mux.HandleFunc("POST /api/v1/nodes/batch-upgrade", s.requireReverified(s.handleBatchUpgradeNodes))
	s.mux.HandleFunc("DELETE /api/v1/nodes/{id}", s.requireReverified(s.handleRevokeNode))

	// Register feature modules with identity token protection
	modMux := http.NewServeMux()
	modMux.HandleFunc("GET /api/v1/nodes/{node}/tasks", s.handleListTasks)
	modMux.HandleFunc("GET /api/v1/nodes/{node}/tasks/{id}", s.handleGetTask)
	modMux.HandleFunc("POST /api/v1/nodes/{node}/_agent_upgrade", s.handleAgentUpgradeTrigger)
	for _, mod := range s.opts.Modules {
		// Always register module HTTP routes so optional on-demand modules (e.g. Docker) can report status and trigger installation even before their daemon is present; `/api/v1/modules` still probes live `Available()`.
		mod.Register(modMux)
	}
	s.mux.Handle("/api/v1/nodes/", s.requireIdentityToken(modMux.ServeHTTP))
}

func (s *CoreServer) handleCLICertAutoSync(w http.ResponseWriter, r *http.Request) {
	id, err := strconv.ParseInt(r.PathValue("id"), 10, 64)
	if err != nil {
		WriteError(w, http.StatusBadRequest, "INVALID_ID", "无效证书 ID", nil)
		return
	}
	type certAutoSyncer interface {
		AutoSyncCertAny(ctx context.Context, certID int64) (any, error)
	}
	for _, mod := range s.opts.Modules {
		if syncer, ok := mod.(certAutoSyncer); ok {
			results, sErr := syncer.AutoSyncCertAny(r.Context(), id)
			if sErr != nil {
				WriteError(w, http.StatusInternalServerError, "AUTO_SYNC_FAILED", sErr.Error(), nil)
				return
			}
			WriteJSON(w, http.StatusOK, map[string]any{"results": results})
			return
		}
	}
	WriteJSON(w, http.StatusOK, map[string]any{"results": []any{}})
}

func (s *CoreServer) buildCoreStatus(ctx context.Context) ipc.CoreStatus {
	gwPID := 0
	if s.opts.GatewayPIDFunc != nil {
		gwPID = s.opts.GatewayPIDFunc()
	}
	adminUser := ""
	if u, err := s.opts.Store.GetPrimaryAdmin(ctx); err == nil {
		adminUser = u.Username
	}
	cfgSnap := s.settings.CurrentConfig()
	return ipc.CoreStatus{
		Status:        "ok",
		Version:       version.Short(),
		Role:          cfgSnap.Node.Role,
		SafeMode:      cfgSnap.Node.SafeMode,
		TLSMode:       cfgSnap.Server.TLSMode,
		CorePID:       os.Getpid(),
		GatewayPID:    gwPID,
		AdminUsername: adminUser,
		AccessURL:     cfgSnap.AccessURL(""),
		UptimeSec:     int64(time.Since(s.opts.StartedAt).Seconds()),
	}
}

func (s *CoreServer) handleHealth(w http.ResponseWriter, r *http.Request) {
	WriteJSON(w, http.StatusOK, s.buildCoreStatus(r.Context()))
}

func (s *CoreServer) handleCLIStatus(w http.ResponseWriter, r *http.Request) {
	WriteJSON(w, http.StatusOK, s.buildCoreStatus(r.Context()))
}

func (s *CoreServer) handleCLIPasswd(w http.ResponseWriter, r *http.Request) {
	var req struct {
		Password string `json:"password"`
	}
	if err := json.NewDecoder(r.Body).Decode(&req); err != nil || len(req.Password) < 6 {
		WriteError(w, http.StatusBadRequest, "INVALID_PASSWORD", "password must be at least 6 characters", nil)
		return
	}
	u, err := s.opts.Store.GetPrimaryAdmin(r.Context())
	if err != nil {
		WriteError(w, http.StatusNotFound, "ADMIN_NOT_FOUND", err.Error(), nil)
		return
	}
	hash, err := security.HashPassword(req.Password)
	if err != nil {
		WriteError(w, http.StatusInternalServerError, "HASH_ERROR", err.Error(), nil)
		return
	}
	if err := s.opts.Store.UpdateUserPassword(r.Context(), u.ID, hash); err != nil {
		WriteError(w, http.StatusInternalServerError, "DB_ERROR", err.Error(), nil)
		return
	}
	_, _ = s.opts.Store.DeleteOtherSessions(r.Context(), u.ID, "")
	_ = s.opts.Store.WriteAudit(r.Context(), "root(cli)", "127.0.0.1", "user.reset_password", u.Username, "success", "")
	WriteJSON(w, http.StatusOK, map[string]any{"username": u.Username, "updated": true})
}

func (s *CoreServer) handleCLIUsername(w http.ResponseWriter, r *http.Request) {
	var req struct {
		Username string `json:"username"`
	}
	if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
		WriteError(w, http.StatusBadRequest, "BAD_REQUEST", err.Error(), nil)
		return
	}
	req.Username = strings.TrimSpace(req.Username)
	if err := security.ValidateAdminUsername(req.Username); err != nil {
		WriteError(w, http.StatusBadRequest, "INVALID_USERNAME", err.Error(), nil)
		return
	}
	u, err := s.opts.Store.GetPrimaryAdmin(r.Context())
	if err != nil {
		WriteError(w, http.StatusNotFound, "ADMIN_NOT_FOUND", err.Error(), nil)
		return
	}
	if err := s.opts.Store.UpdateUsername(r.Context(), u.ID, req.Username); err != nil {
		WriteError(w, http.StatusInternalServerError, "DB_ERROR", err.Error(), nil)
		return
	}
	_ = s.opts.Store.WriteAudit(r.Context(), "root(cli)", "127.0.0.1", "user.change_username", req.Username, "success", "from="+u.Username)
	WriteJSON(w, http.StatusOK, map[string]any{"username": req.Username, "updated": true})
}

func (s *CoreServer) handleCLI2FAOff(w http.ResponseWriter, r *http.Request) {
	u, err := s.opts.Store.GetPrimaryAdmin(r.Context())
	if err != nil {
		WriteError(w, http.StatusNotFound, "ADMIN_NOT_FOUND", err.Error(), nil)
		return
	}
	if err := s.opts.Store.DisableUser2FA(r.Context(), u.ID); err != nil {
		WriteError(w, http.StatusInternalServerError, "DB_ERROR", err.Error(), nil)
		return
	}
	_, _ = s.opts.Store.DeleteOtherSessions(r.Context(), u.ID, "")
	_ = s.opts.Store.WriteAudit(r.Context(), "root(cli)", "127.0.0.1", "user.disable_2fa", u.Username, "success", "")
	WriteJSON(w, http.StatusOK, map[string]any{"disabled": true})
}

func (s *CoreServer) handleCLIWhitelistClear(w http.ResponseWriter, r *http.Request) {
	if err := s.opts.Store.DeleteSetting(r.Context(), "ip_whitelist"); err != nil {
		WriteError(w, http.StatusInternalServerError, "DB_ERROR", err.Error(), nil)
		return
	}
	_ = s.opts.Store.WriteAudit(r.Context(), "root(cli)", "127.0.0.1", "security.clear_whitelist", "panel", "success", "")
	WriteJSON(w, http.StatusOK, map[string]any{"cleared": true})
}

type AuthCheckRequest struct {
	RequestID       string `json:"request_id"`
	NodeID          string `json:"node_id"`
	Method          string `json:"method"`
	Path            string `json:"path"`
	ClientIP        string `json:"client_ip"`
	CSRFToken       string `json:"csrf_token"`
	IsWebSocket     bool   `json:"is_ws,omitempty"`
	HasProxyHeaders bool   `json:"has_proxy_hdrs,omitempty"`
}

type AuthCheckResponse struct {
	Token    string `json:"token"`
	Username string `json:"username"`
}

func (s *CoreServer) checkIPAllowed(ctx context.Context, clientIP string, hasProxyHeaders bool) bool {
	raw, err := s.opts.Store.GetSetting(ctx, "ip_whitelist")
	if err != nil || strings.TrimSpace(raw) == "" {
		return true
	}
	ip := net.ParseIP(clientIP)
	cfgSnap := s.settings.CurrentConfig()
	// SafeMode loopback bypass only applies to direct local/SSH-tunnel traffic,
	// never to proxied requests arriving via loopback when trust_loopback_proxy is disabled.
	if ip != nil && ip.IsLoopback() && cfgSnap.Node.SafeMode && !hasProxyHeaders {
		return true
	}
	for _, token := range strings.FieldsFunc(raw, func(r rune) bool {
		return r == ',' || r == '\n' || r == ';' || r == ' '
	}) {
		token = strings.TrimSpace(token)
		if token == "" {
			continue
		}
		if strings.Contains(token, "/") {
			if _, cidr, err := net.ParseCIDR(token); err == nil && ip != nil && cidr.Contains(ip) {
				return true
			}
		} else if token == clientIP {
			return true
		}
	}
	return false
}

func (s *CoreServer) handleAuthCheck(w http.ResponseWriter, r *http.Request) {
	var req AuthCheckRequest
	if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
		WriteError(w, http.StatusBadRequest, "BAD_AUTH_CHECK", "invalid auth check payload", nil)
		return
	}

	now := time.Now()
	if req.NodeID == "" {
		req.NodeID = "local"
	}

	// 0. Core-signed single-use internal MCP relay token for forwarding Master -> Agent calls via local Gateway.
	//    The outer caller already passed IP whitelist / SO_PEERCRED and MCP tool scope guardrails;
	//    Ed25519 signature + single-use JTI + exact method/path binding prevents forgery or replay.
	if internalTok := strings.TrimSpace(r.Header.Get(ipc.HeaderInternalMCPToken)); internalTok != "" {
		if req.NodeID == "local" {
			WriteError(w, http.StatusForbidden, "INVALID_RELAY_TARGET", "internal MCP relay token is only valid for remote nodes", nil)
			return
		}
		claims, err := s.opts.Verifier.Verify(internalTok, req.Method, req.Path, now)
		if err != nil {
			WriteError(w, http.StatusUnauthorized, "INVALID_INTERNAL_MCP_TOKEN", "无效或已过期的内部 MCP 转发令牌", nil)
			return
		}
		var relayScopes []string
		relayReverified := claims.Reverified
		if strings.HasPrefix(claims.SessionID, "apikey:") {
			idStr := strings.TrimPrefix(claims.SessionID, "apikey:")
			keyID, parseErr := strconv.ParseInt(idStr, 10, 64)
			if parseErr != nil {
				WriteError(w, http.StatusUnauthorized, "INVALID_API_KEY", "无效 API Key 会话", nil)
				return
			}
			apiKey, kErr := s.opts.Store.GetAPIKeyByID(r.Context(), keyID)
			if kErr != nil {
				WriteError(w, http.StatusUnauthorized, "INVALID_API_KEY", "无效或已过期的 API Key", nil)
				return
			}
			if scopeErr := checkAPIKeyScopeForRequestWithOpts(apiKey.Scopes, req.Method, req.Path, req.IsWebSocket, true); scopeErr != nil {
				WriteError(w, http.StatusForbidden, "INSUFFICIENT_SCOPE", scopeErr.Error(), nil)
				return
			}
			relayScopes = mcp.ParseScopes(apiKey.Scopes)
			relayReverified = mcp.ScopesAllowFullAdminTakeover(relayScopes)
		}
		tok, err := s.opts.Issuer.Issue(ipc.IdentityClaims{
			RequestID:  req.RequestID,
			NodeID:     req.NodeID,
			UserID:     claims.UserID,
			Username:   claims.Username,
			SessionID:  claims.SessionID,
			Scopes:     relayScopes,
			Reverified: relayReverified,
			Method:     req.Method,
			Path:       req.Path,
			ClientIP:   claims.ClientIP,
		}, now)
		if err != nil {
			WriteError(w, http.StatusInternalServerError, "TOKEN_ISSUE_FAILED", err.Error(), nil)
			return
		}
		WriteJSON(w, http.StatusOK, AuthCheckResponse{Token: tok, Username: claims.Username})
		return
	}

	if !s.checkIPAllowed(r.Context(), req.ClientIP, req.HasProxyHeaders) {
		WriteError(w, http.StatusForbidden, "IP_NOT_ALLOWED", "当前 IP 不在面板白名单内", nil)
		return
	}

	// 1. Check Bearer API Key authentication (§11)
	if authz := strings.TrimSpace(r.Header.Get("Authorization")); strings.HasPrefix(authz, "Bearer ") {
		bearer := strings.TrimSpace(strings.TrimPrefix(authz, "Bearer "))
		apiKey, username, err := s.opts.Auth.ValidateAPIKey(r.Context(), bearer, now)
		if err != nil {
			WriteError(w, http.StatusUnauthorized, "INVALID_API_KEY", "无效或已过期的 API Key", nil)
			return
		}
		if scopeErr := checkAPIKeyScopeForRequestWithOpts(apiKey.Scopes, req.Method, req.Path, req.IsWebSocket, false); scopeErr != nil {
			WriteError(w, http.StatusForbidden, "INSUFFICIENT_SCOPE", scopeErr.Error(), nil)
			return
		}
		keyScopes := mcp.ParseScopes(apiKey.Scopes)
		tok, err := s.opts.Issuer.Issue(ipc.IdentityClaims{
			RequestID:  req.RequestID,
			NodeID:     req.NodeID,
			UserID:     apiKey.UserID,
			Username:   username,
			SessionID:  fmt.Sprintf("apikey:%d", apiKey.ID),
			Scopes:     keyScopes,
			Reverified: mcp.ScopesAllowFullAdminTakeover(keyScopes),
			Method:     req.Method,
			Path:       req.Path,
			ClientIP:   req.ClientIP,
		}, now)
		if err != nil {
			WriteError(w, http.StatusInternalServerError, "TOKEN_ISSUE_FAILED", err.Error(), nil)
			return
		}
		WriteJSON(w, http.StatusOK, AuthCheckResponse{Token: tok, Username: username})
		return
	}

	// 2. Check browser session Cookie + CSRF
	var rawSession string
	if c, err := r.Cookie(auth.SessionCookieName); err == nil {
		rawSession = c.Value
	}
	sess, err := s.opts.Auth.ValidateRequestSession(r.Context(), rawSession, req.Method, req.CSRFToken, req.ClientIP, now)
	if err != nil {
		if errors.Is(err, auth.ErrCSRFInvalid) {
			WriteError(w, http.StatusForbidden, "CSRF_INVALID", "无效或缺失的 X-CSRF-Token 请求头", nil)
			return
		}
		WriteError(w, http.StatusUnauthorized, "UNAUTHORIZED", "请先登录面板", nil)
		return
	}

	tok, err := s.opts.Issuer.Issue(ipc.IdentityClaims{
		RequestID:  req.RequestID,
		NodeID:     req.NodeID,
		UserID:     sess.UserID,
		Username:   sess.Username,
		SessionID:  sess.ID,
		Reverified: s.opts.Auth.IsSessionRecentlyReverified(r.Context(), sess.ID, now),
		Method:     req.Method,
		Path:       req.Path,
		ClientIP:   req.ClientIP,
	}, now)
	if err != nil {
		WriteError(w, http.StatusInternalServerError, "TOKEN_ISSUE_FAILED", err.Error(), nil)
		return
	}

	WriteJSON(w, http.StatusOK, AuthCheckResponse{
		Token:    tok,
		Username: sess.Username,
	})
}

func (s *CoreServer) handleLogin(w http.ResponseWriter, r *http.Request) {
	clientIP := clientIPFromHeader(r)
	hasProxyHdrs := r.Header.Get("X-ZP-Has-Proxy-Headers") == "1"
	if !s.checkIPAllowed(r.Context(), clientIP, hasProxyHdrs) {
		WriteError(w, http.StatusForbidden, "IP_NOT_ALLOWED", "当前 IP 不在面板白名单内", nil)
		return
	}
	if !s.oidc.PublicProviders(r.Context()).PasswordEnabled {
		WriteError(w, http.StatusForbidden, "PASSWORD_LOGIN_DISABLED", "当前面板已禁用本地密码登录，请使用 OIDC 单点登录（应急恢复可在 SSH 执行 sudo zp oidc off）", nil)
		return
	}
	var req struct {
		Username string `json:"username"`
		Password string `json:"password"`
		TOTPCode string `json:"totp_code"`
	}
	if err := json.NewDecoder(http.MaxBytesReader(w, r.Body, 8192)).Decode(&req); err != nil {
		WriteError(w, http.StatusBadRequest, "INVALID_JSON", "请求格式错误", nil)
		return
	}

	res, err := s.opts.Auth.Login(r.Context(), req.Username, req.Password, req.TOTPCode, clientIP, r.UserAgent(), time.Now())
	if err != nil {
		switch {
		case errors.Is(err, auth.ErrMFARequired):
			WriteJSON(w, http.StatusOK, map[string]any{"mfa_required": true})
			return
		case errors.Is(err, auth.ErrMFAInvalid):
			WriteError(w, http.StatusUnauthorized, "MFA_INVALID", err.Error(), nil)
			return
		case errors.Is(err, auth.ErrRateLimited):
			if s.notify != nil {
				pol := s.notify.LoadPolicy(r.Context())
				if pol.LoginLockEnabled {
					go func(ip, user string) {
						_, _ = s.notify.Emit(context.Background(), notify.Message{
							EventKey: "security.login_lock." + ip,
							Category: "security",
							Severity: "critical",
							Title:    "面板登录防爆破限流已触发",
							Body:     fmt.Sprintf("来源 IP %s 连续多次尝试登录账号 %q 失败，已触发指数退避锁定拦截。", ip, user),
						}, false)
					}(clientIP, req.Username)
				}
			}
			WriteError(w, http.StatusTooManyRequests, "RATE_LIMITED", err.Error(), nil)
			return
		default:
			WriteError(w, http.StatusUnauthorized, "AUTH_FAILED", "用户名或密码错误", nil)
			return
		}
	}

	cfgSnap := s.settings.CurrentConfig()
	http.SetCookie(w, &http.Cookie{
		Name:     auth.SessionCookieName,
		Value:    res.RawToken,
		Path:     "/",
		HttpOnly: true,
		Secure:   cfgSnap.Server.TLSMode != "off",
		SameSite: http.SameSiteStrictMode,
		MaxAge:   int(auth.SessionMaxLifetime.Seconds()),
	})

	if s.notify != nil {
		pol := s.notify.LoadPolicy(r.Context())
		if pol.LoginSuccessEnabled {
			go func(user, ip, ua string) {
				_, _ = s.notify.Emit(context.Background(), notify.Message{
					EventKey: "security.login_ok." + ip,
					Category: "security",
					Severity: "info",
					Title:    fmt.Sprintf("管理员登录面板 (%s)", user),
					Body:     fmt.Sprintf("管理员账号 %s 已从 IP %s 登录面板。\nUser-Agent: %s", user, ip, ua),
				}, false)
			}(res.User.Username, clientIP, r.UserAgent())
		}
	}

	WriteJSON(w, http.StatusOK, map[string]any{
		"user": map[string]any{
			"id":           res.User.ID,
			"username":     res.User.Username,
			"totp_enabled": res.User.TOTPEnabled,
		},
		"csrf_token": res.Session.CSRFToken,
	})
}

func (s *CoreServer) handleLogout(w http.ResponseWriter, r *http.Request) {
	clientIP := clientIPFromHeader(r)
	if c, err := r.Cookie(auth.SessionCookieName); err == nil {
		_ = s.opts.Auth.Logout(r.Context(), c.Value, clientIP)
	}
	cfgSnap := s.settings.CurrentConfig()
	http.SetCookie(w, &http.Cookie{
		Name:     auth.SessionCookieName,
		Value:    "",
		Path:     "/",
		HttpOnly: true,
		Secure:   cfgSnap.Server.TLSMode != "off",
		SameSite: http.SameSiteStrictMode,
		MaxAge:   -1,
	})
	WriteJSON(w, http.StatusOK, map[string]any{"logged_out": true})
}

func (s *CoreServer) handleMe(w http.ResponseWriter, r *http.Request) {
	claims, _ := ClaimsFromContext(r.Context())
	var csrf string
	if c, err := r.Cookie(auth.SessionCookieName); err == nil {
		if sess, err := s.opts.Store.GetSessionByTokenHash(r.Context(), security.SHA256Hex(c.Value)); err == nil {
			csrf = sess.CSRFToken
		}
	}
	totpEnabled := false
	if u, err := s.opts.Store.GetUserByID(r.Context(), claims.UserID); err == nil {
		totpEnabled = u.TOTPEnabled
	}
	now := time.Now()
	cfgSnap := s.settings.CurrentConfig()
	WriteJSON(w, http.StatusOK, map[string]any{
		"user": map[string]any{
			"id":           claims.UserID,
			"username":     claims.Username,
			"totp_enabled": totpEnabled,
		},
		"csrf_token": csrf,
		"reverified": s.opts.Auth.IsSessionRecentlyReverified(r.Context(), claims.SessionID, now),
		"node_role":  cfgSnap.Node.Role,
		"version":    version.Short(),
		"panel_name": s.currentPanelName(r.Context()),
		"panel_logo": s.currentPanelLogo(r.Context()),
		"pending":    s.settings.Status(now),
	})
}

func (s *CoreServer) handleReverify(w http.ResponseWriter, r *http.Request) {
	claims, _ := ClaimsFromContext(r.Context())
	var req struct {
		Password string `json:"password"`
		TOTPCode string `json:"totp_code"`
	}
	if err := json.NewDecoder(http.MaxBytesReader(w, r.Body, 8192)).Decode(&req); err != nil {
		WriteError(w, http.StatusBadRequest, "INVALID_JSON", "请求格式错误", nil)
		return
	}
	if err := s.opts.Auth.ReverifySession(r.Context(), claims.SessionID, req.Password, req.TOTPCode, claims.ClientIP, time.Now()); err != nil {
		if errors.Is(err, auth.ErrRateLimited) {
			WriteError(w, http.StatusTooManyRequests, "RATE_LIMITED", err.Error(), nil)
			return
		}
		if errors.Is(err, auth.ErrUnauthorized) {
			WriteError(w, http.StatusUnauthorized, "UNAUTHORIZED", "会话已失效，请重新登录", nil)
			return
		}
		WriteError(w, http.StatusForbidden, "REVERIFY_FAILED", err.Error(), nil)
		return
	}
	WriteJSON(w, http.StatusOK, map[string]any{"reverified": true, "valid_for_sec": int(auth.ReverifyWindow.Seconds())})
}

func (s *CoreServer) handleChangeUsername(w http.ResponseWriter, r *http.Request) {
	claims, _ := ClaimsFromContext(r.Context())
	var req struct {
		NewUsername string `json:"new_username"`
	}
	if err := json.NewDecoder(http.MaxBytesReader(w, r.Body, 8192)).Decode(&req); err != nil {
		WriteError(w, http.StatusBadRequest, "INVALID_JSON", "请求格式错误", nil)
		return
	}
	req.NewUsername = strings.TrimSpace(req.NewUsername)
	if err := security.ValidateAdminUsername(req.NewUsername); err != nil {
		WriteError(w, http.StatusBadRequest, "INVALID_USERNAME", err.Error(), nil)
		return
	}
	u, err := s.opts.Store.GetUserByID(r.Context(), claims.UserID)
	if err != nil {
		WriteError(w, http.StatusNotFound, "USER_NOT_FOUND", "用户不存在", nil)
		return
	}
	if req.NewUsername == u.Username {
		WriteJSON(w, http.StatusOK, map[string]any{"username": u.Username, "updated": false})
		return
	}
	if err := s.opts.Store.UpdateUsername(r.Context(), u.ID, req.NewUsername); err != nil {
		WriteError(w, http.StatusConflict, "USERNAME_CONFLICT", "更新用户名失败（该用户名不可用）", nil)
		return
	}
	_ = s.opts.Store.WriteAudit(r.Context(), claims.Username, claims.ClientIP, "user.change_username", req.NewUsername, "success", "from="+u.Username)
	WriteJSON(w, http.StatusOK, map[string]any{"username": req.NewUsername, "updated": true})
}

func (s *CoreServer) handleChangePassword(w http.ResponseWriter, r *http.Request) {
	claims, _ := ClaimsFromContext(r.Context())
	var req struct {
		CurrentPassword string `json:"current_password"`
		NewPassword     string `json:"new_password"`
	}
	if err := json.NewDecoder(http.MaxBytesReader(w, r.Body, 8192)).Decode(&req); err != nil {
		WriteError(w, http.StatusBadRequest, "INVALID_JSON", "请求格式错误", nil)
		return
	}
	if len(req.NewPassword) < 8 {
		WriteError(w, http.StatusBadRequest, "WEAK_PASSWORD", "新密码长度至少为 8 位", nil)
		return
	}
	u, err := s.opts.Store.GetUserByID(r.Context(), claims.UserID)
	if err != nil {
		WriteError(w, http.StatusNotFound, "USER_NOT_FOUND", "用户不存在", nil)
		return
	}
	ok, err := security.VerifyPassword(req.CurrentPassword, u.PasswordHash)
	if err != nil || !ok {
		_ = s.opts.Store.WriteAudit(r.Context(), claims.Username, claims.ClientIP, "user.change_password", u.Username, "failed", "wrong_current_password")
		WriteError(w, http.StatusBadRequest, "WRONG_PASSWORD", "当前密码不正确", nil)
		return
	}
	hash, err := security.HashPassword(req.NewPassword)
	if err != nil {
		WriteError(w, http.StatusInternalServerError, "HASH_ERROR", err.Error(), nil)
		return
	}
	if err := s.opts.Store.UpdateUserPassword(r.Context(), u.ID, hash); err != nil {
		WriteError(w, http.StatusInternalServerError, "DB_ERROR", err.Error(), nil)
		return
	}
	_, _ = s.opts.Store.DeleteOtherSessions(r.Context(), u.ID, claims.SessionID)
	_ = s.opts.Store.WriteAudit(r.Context(), claims.Username, claims.ClientIP, "user.change_password", u.Username, "success", "")
	WriteJSON(w, http.StatusOK, map[string]any{"updated": true})
}

// --- 2FA Handlers ---

func (s *CoreServer) handle2FAStatus(w http.ResponseWriter, r *http.Request) {
	claims, _ := ClaimsFromContext(r.Context())
	u, err := s.opts.Store.GetUserByID(r.Context(), claims.UserID)
	if err != nil {
		WriteError(w, http.StatusNotFound, "USER_NOT_FOUND", "用户不存在", nil)
		return
	}
	remaining := 0
	if u.RecoveryCodes != "" {
		var hashes []string
		if json.Unmarshal([]byte(u.RecoveryCodes), &hashes) == nil {
			remaining = len(hashes)
		}
	}
	WriteJSON(w, http.StatusOK, map[string]any{
		"enabled":            u.TOTPEnabled,
		"recovery_remaining": remaining,
	})
}

func (s *CoreServer) handle2FASetup(w http.ResponseWriter, r *http.Request) {
	claims, _ := ClaimsFromContext(r.Context())
	secret, uri, err := s.opts.Auth.Prepare2FA(claims.Username)
	if err != nil {
		WriteError(w, http.StatusInternalServerError, "TOTP_GEN_ERROR", err.Error(), nil)
		return
	}
	WriteJSON(w, http.StatusOK, map[string]any{
		"secret":      secret,
		"otpauth_uri": uri,
	})
}

func (s *CoreServer) handle2FAEnable(w http.ResponseWriter, r *http.Request) {
	claims, _ := ClaimsFromContext(r.Context())
	var req struct {
		Secret string `json:"secret"`
		Code   string `json:"code"`
	}
	if err := json.NewDecoder(http.MaxBytesReader(w, r.Body, 8192)).Decode(&req); err != nil {
		WriteError(w, http.StatusBadRequest, "INVALID_JSON", "请求格式错误", nil)
		return
	}
	recoveryCodes, err := s.opts.Auth.Enable2FA(r.Context(), claims.UserID, claims.Username, req.Secret, req.Code, claims.ClientIP, time.Now())
	if err != nil {
		WriteError(w, http.StatusBadRequest, "TOTP_VERIFY_FAILED", err.Error(), nil)
		return
	}
	WriteJSON(w, http.StatusOK, map[string]any{
		"enabled":        true,
		"recovery_codes": recoveryCodes,
	})
}

func (s *CoreServer) handle2FADisable(w http.ResponseWriter, r *http.Request) {
	claims, _ := ClaimsFromContext(r.Context())
	if err := s.opts.Auth.Disable2FA(r.Context(), claims.UserID, claims.Username, claims.ClientIP); err != nil {
		WriteError(w, http.StatusInternalServerError, "DB_ERROR", err.Error(), nil)
		return
	}
	_, _ = s.opts.Store.DeleteOtherSessions(r.Context(), claims.UserID, claims.SessionID)
	WriteJSON(w, http.StatusOK, map[string]any{"enabled": false})
}

// --- Session Handlers ---

func (s *CoreServer) handleListSessions(w http.ResponseWriter, r *http.Request) {
	claims, _ := ClaimsFromContext(r.Context())
	list, err := s.opts.Store.ListSessionsByUser(r.Context(), claims.UserID)
	if err != nil {
		WriteError(w, http.StatusInternalServerError, "DB_ERROR", err.Error(), nil)
		return
	}
	type sessionView struct {
		ID         string    `json:"id"`
		IP         string    `json:"ip"`
		UserAgent  string    `json:"user_agent"`
		CreatedAt  time.Time `json:"created_at"`
		LastSeenAt time.Time `json:"last_seen_at"`
		ExpiresAt  time.Time `json:"expires_at"`
		Current    bool      `json:"current"`
	}
	out := make([]sessionView, 0, len(list))
	for _, sess := range list {
		out = append(out, sessionView{
			ID:         sess.ID,
			IP:         sess.IP,
			UserAgent:  sess.UserAgent,
			CreatedAt:  sess.CreatedAt,
			LastSeenAt: sess.LastSeenAt,
			ExpiresAt:  sess.ExpiresAt,
			Current:    sess.ID == claims.SessionID,
		})
	}
	WriteJSON(w, http.StatusOK, map[string]any{"items": out})
}

func (s *CoreServer) handleRevokeSession(w http.ResponseWriter, r *http.Request) {
	claims, _ := ClaimsFromContext(r.Context())
	targetID := r.PathValue("id")
	if err := s.opts.Store.DeleteSessionByID(r.Context(), claims.UserID, targetID); err != nil {
		WriteError(w, http.StatusNotFound, "SESSION_NOT_FOUND", "会话不存在", nil)
		return
	}
	_ = s.opts.Store.WriteAudit(r.Context(), claims.Username, claims.ClientIP, "session.revoke", targetID, "success", "")
	WriteJSON(w, http.StatusOK, map[string]any{"revoked": true})
}

func (s *CoreServer) handleRevokeOtherSessions(w http.ResponseWriter, r *http.Request) {
	claims, _ := ClaimsFromContext(r.Context())
	count, err := s.opts.Store.DeleteOtherSessions(r.Context(), claims.UserID, claims.SessionID)
	if err != nil {
		WriteError(w, http.StatusInternalServerError, "DB_ERROR", err.Error(), nil)
		return
	}
	_ = s.opts.Store.WriteAudit(r.Context(), claims.Username, claims.ClientIP, "session.revoke_others", "panel", "success", fmt.Sprintf("count=%d", count))
	WriteJSON(w, http.StatusOK, map[string]any{"revoked_count": count})
}

// --- API Key Handlers ---

func (s *CoreServer) handleListAPIKeys(w http.ResponseWriter, r *http.Request) {
	claims, _ := ClaimsFromContext(r.Context())
	items, err := s.opts.Store.ListAPIKeys(r.Context(), claims.UserID)
	if err != nil {
		WriteError(w, http.StatusInternalServerError, "DB_ERROR", err.Error(), nil)
		return
	}
	if items == nil {
		items = []store.APIKey{}
	}
	WriteJSON(w, http.StatusOK, map[string]any{"items": items})
}

func (s *CoreServer) handleCreateAPIKey(w http.ResponseWriter, r *http.Request) {
	claims, _ := ClaimsFromContext(r.Context())
	var req struct {
		Name    string   `json:"name"`
		Scopes  []string `json:"scopes"`
		TTLDays int      `json:"ttl_days"`
	}
	if err := json.NewDecoder(http.MaxBytesReader(w, r.Body, 8192)).Decode(&req); err != nil {
		WriteError(w, http.StatusBadRequest, "INVALID_JSON", "请求格式错误", nil)
		return
	}
	plainKey, rec, err := s.opts.Auth.CreateAPIKey(r.Context(), claims.UserID, claims.Username, req.Name, req.Scopes, req.TTLDays, claims.ClientIP)
	if err != nil {
		WriteError(w, http.StatusBadRequest, "CREATE_KEY_FAILED", err.Error(), nil)
		return
	}
	WriteJSON(w, http.StatusCreated, map[string]any{
		"key":  plainKey, // Shown ONLY once at creation (§11)
		"item": rec,
	})
}

func (s *CoreServer) handleDeleteAPIKey(w http.ResponseWriter, r *http.Request) {
	claims, _ := ClaimsFromContext(r.Context())
	id, err := strconv.ParseInt(r.PathValue("id"), 10, 64)
	if err != nil {
		WriteError(w, http.StatusBadRequest, "INVALID_ID", "无效的 API Key ID", nil)
		return
	}
	if err := s.opts.Store.DeleteAPIKey(r.Context(), claims.UserID, id); err != nil {
		WriteError(w, http.StatusNotFound, "KEY_NOT_FOUND", "API Key 不存在", nil)
		return
	}
	_ = s.opts.Store.WriteAudit(r.Context(), claims.Username, claims.ClientIP, "apikey.delete", strconv.FormatInt(id, 10), "success", "")
	WriteJSON(w, http.StatusOK, map[string]any{"deleted": true})
}

// --- Panel Settings + 60s Confirmation / Auto-Rollback (§10.8) ---

func (s *CoreServer) currentPanelName(ctx context.Context) string {
	if s.opts.Store != nil {
		if raw, err := s.opts.Store.GetSetting(ctx, "panel_name"); err == nil {
			clean := strings.TrimSpace(strings.NewReplacer("\r", "", "\n", "").Replace(raw))
			if clean != "" {
				return clean
			}
		}
	}
	return "ZeroPanel"
}

func (s *CoreServer) currentPanelLogo(ctx context.Context) string {
	if s.opts.Store != nil {
		if raw, err := s.opts.Store.GetSetting(ctx, "panel_logo"); err == nil {
			if clean, vErr := validatePanelLogoValue(raw); vErr == nil && clean != "" {
				return clean
			}
		}
	}
	return ""
}

func validatePanelLogoValue(raw string) (string, error) {
	clean := strings.TrimSpace(strings.NewReplacer("\r", "", "\n", "").Replace(raw))
	if clean == "" {
		return "", nil
	}
	if len(clean) > 360*1024 {
		return "", errors.New("自定义 Logo 图片体积过大（请控制在 256 KB 以内）")
	}
	lower := strings.ToLower(clean)
	if strings.HasPrefix(lower, "https://") || strings.HasPrefix(lower, "http://") {
		if strings.ContainsAny(clean, " \t\"'<>") {
			return "", errors.New("Logo 图片链接包含非法字符")
		}
		return clean, nil
	}
	allowedDataPrefixes := []string{
		"data:image/png;base64,",
		"data:image/jpeg;base64,",
		"data:image/jpg;base64,",
		"data:image/webp;base64,",
		"data:image/gif;base64,",
		"data:image/x-icon;base64,",
		"data:image/vnd.microsoft.icon;base64,",
		"data:image/svg+xml;base64,",
	}
	for _, pfx := range allowedDataPrefixes {
		if strings.HasPrefix(lower, pfx) {
			b64Part := strings.TrimSpace(clean[len(pfx):])
			if b64Part == "" {
				return "", errors.New("Logo 图片数据为空")
			}
			if _, err := base64.StdEncoding.DecodeString(b64Part); err != nil {
				return "", errors.New("Logo 图片 Base64 编码无效")
			}
			return pfx + b64Part, nil
		}
	}
	return "", errors.New("仅支持 PNG / JPG / WebP / SVG / ICO / GIF 图片或 http(s):// 图片地址")
}

func (s *CoreServer) handleGetPanelSettings(w http.ResponseWriter, r *http.Request) {
	ctx := r.Context()
	cfgSnap := s.settings.CurrentConfig()
	wl, _ := s.opts.Store.GetSetting(ctx, "ip_whitelist")
	bindIPStr, _ := s.opts.Store.GetSetting(ctx, "session_bind_ip")
	repoPolicy, err := s.opts.Store.GetSetting(ctx, "repo_policy")
	if err != nil || repoPolicy == "" {
		repoPolicy = "all"
	}
	WriteJSON(w, http.StatusOK, map[string]any{
		"panel_name":           s.currentPanelName(ctx),
		"panel_logo":           s.currentPanelLogo(ctx),
		"listen":               cfgSnap.Server.Listen,
		"port":                 cfgSnap.Server.Port,
		"entry":                cfgSnap.Server.Entry,
		"safe_mode":            cfgSnap.Node.SafeMode,
		"tls_mode":             cfgSnap.Server.TLSMode,
		"domain":               cfgSnap.Server.Domain,
		"ip_whitelist":         wl,
		"session_bind_ip":      bindIPStr == "true",
		"trust_loopback_proxy": cfgSnap.Server.TrustLoopbackProxy,
		"repo_policy":          repoPolicy,
		"access_url":           cfgSnap.AccessURL(""),
		"pending":              s.settings.Status(time.Now()),
	})
}

func (s *CoreServer) handleUpdatePanelSettings(w http.ResponseWriter, r *http.Request) {
	claims, _ := ClaimsFromContext(r.Context())
	var req PanelSettingsPayload
	if err := json.NewDecoder(http.MaxBytesReader(w, r.Body, 512*1024)).Decode(&req); err != nil {
		WriteError(w, http.StatusBadRequest, "INVALID_JSON", "请求格式错误或内容超出大小限制", nil)
		return
	}

	if req.RepoPolicy != "" && req.RepoPolicy != "all" && req.RepoPolicy != "distro_only" {
		WriteError(w, http.StatusBadRequest, "INVALID_REPO_POLICY", "repo_policy 必须为 all 或 distro_only", nil)
		return
	}

	if req.PanelName != nil {
		cleanName := strings.TrimSpace(strings.NewReplacer("\r", "", "\n", "").Replace(*req.PanelName))
		if len([]rune(cleanName)) > 40 {
			WriteError(w, http.StatusBadRequest, "PANEL_NAME_TOO_LONG", "面板名称长度不能超过 40 个字符", nil)
			return
		}
		if cleanName == "" || cleanName == "ZeroPanel" {
			_ = s.opts.Store.DeleteSetting(r.Context(), "panel_name")
		} else if err := s.opts.Store.SetSetting(r.Context(), "panel_name", cleanName); err != nil {
			WriteError(w, http.StatusInternalServerError, "DB_ERROR", err.Error(), nil)
			return
		}
	}

	if req.PanelLogo != nil {
		cleanLogo, vErr := validatePanelLogoValue(*req.PanelLogo)
		if vErr != nil {
			WriteError(w, http.StatusBadRequest, "INVALID_PANEL_LOGO", vErr.Error(), nil)
			return
		}
		if cleanLogo == "" {
			_ = s.opts.Store.DeleteSetting(r.Context(), "panel_logo")
		} else if err := s.opts.Store.SetSetting(r.Context(), "panel_logo", cleanLogo); err != nil {
			WriteError(w, http.StatusInternalServerError, "DB_ERROR", err.Error(), nil)
			return
		}
	}

	// Non-lockout preferences apply immediately
	bindVal := "false"
	if req.SessionBindIP {
		bindVal = "true"
	}
	_ = s.opts.Store.SetSetting(r.Context(), "session_bind_ip", bindVal)
	if req.RepoPolicy != "" {
		_ = s.opts.Store.SetSetting(r.Context(), "repo_policy", req.RepoPolicy)
	}

	getWL := func(ctx context.Context) (string, bool) {
		v, err := s.opts.Store.GetSetting(ctx, "ip_whitelist")
		if err != nil {
			return "", false
		}
		return v, true
	}
	setWL := func(ctx context.Context, v string) error {
		if strings.TrimSpace(v) == "" {
			return s.opts.Store.DeleteSetting(ctx, "ip_whitelist")
		}
		return s.opts.Store.SetSetting(ctx, "ip_whitelist", v)
	}

	pendingView, gwReloaded, err := s.settings.ApplyFromWeb(r.Context(), claims.Username, claims.ClientIP, req, getWL, setWL)
	if err != nil {
		_ = s.opts.Store.WriteAudit(r.Context(), claims.Username, claims.ClientIP, "settings.update", "panel", "failed", err.Error())
		WriteError(w, http.StatusBadRequest, "SETTINGS_APPLY_FAILED", err.Error(), nil)
		return
	}

	cfgNow := s.settings.CurrentConfig()
	actionName := "settings.update"
	if pendingView.Active {
		actionName = "settings.apply_pending"
	}
	_ = s.opts.Store.WriteAudit(r.Context(), claims.Username, claims.ClientIP, actionName, "panel", "success",
		fmt.Sprintf("port=%d entry=%s safe_mode=%v", cfgNow.Server.Port, cfgNow.Server.Entry, cfgNow.Node.SafeMode))

	WriteJSON(w, http.StatusOK, map[string]any{
		"panel_name":       s.currentPanelName(r.Context()),
		"panel_logo":       s.currentPanelLogo(r.Context()),
		"pending":          pendingView,
		"gateway_reloaded": gwReloaded,
		"new_entry":        cfgNow.Server.Entry,
		"new_port":         cfgNow.Server.Port,
		"new_tls_mode":     cfgNow.Server.TLSMode,
		"access_url":       cfgNow.AccessURL(""),
	})
}

func (s *CoreServer) handleConfirmPanelSettings(w http.ResponseWriter, r *http.Request) {
	claims, _ := ClaimsFromContext(r.Context())
	var req struct {
		PendingID string `json:"pending_id"`
	}
	_ = json.NewDecoder(http.MaxBytesReader(w, r.Body, 4096)).Decode(&req)

	if err := s.settings.Confirm(req.PendingID); err != nil {
		WriteError(w, http.StatusBadRequest, "CONFIRM_FAILED", err.Error(), nil)
		return
	}
	_ = s.opts.Store.WriteAudit(r.Context(), claims.Username, claims.ClientIP, "settings.confirm_change", "panel", "success", "")
	WriteJSON(w, http.StatusOK, map[string]any{"confirmed": true})
}

func (s *CoreServer) handleRollbackPanelSettings(w http.ResponseWriter, r *http.Request) {
	setWL := func(ctx context.Context, v string) error {
		if strings.TrimSpace(v) == "" {
			return s.opts.Store.DeleteSetting(ctx, "ip_whitelist")
		}
		return s.opts.Store.SetSetting(ctx, "ip_whitelist", v)
	}
	if err := s.settings.Rollback(r.Context(), setWL, false); err != nil {
		WriteError(w, http.StatusInternalServerError, "ROLLBACK_FAILED", err.Error(), nil)
		return
	}
	cfgNow := s.settings.CurrentConfig()
	WriteJSON(w, http.StatusOK, map[string]any{
		"rolled_back": true,
		"new_entry":   cfgNow.Server.Entry,
		"new_port":    cfgNow.Server.Port,
		"access_url":  cfgNow.AccessURL(""),
	})
}

// --- Modules & Paginated Audit ---

func (s *CoreServer) handleModules(w http.ResponseWriter, r *http.Request) {
	var list []module.Descriptor
	for _, m := range s.opts.Modules {
		ok, reason := m.Available(s.opts.Platform)
		list = append(list, module.Descriptor{
			ID:        m.ID(),
			Name:      m.Name(),
			Available: ok,
			Reason:    reason,
		})
	}
	WriteJSON(w, http.StatusOK, map[string]any{"modules": list})
}

func (s *CoreServer) handleListTasks(w http.ResponseWriter, r *http.Request) {
	items, err := s.opts.Store.ListRecentTasks(r.Context(), 30)
	if err != nil {
		WriteError(w, http.StatusInternalServerError, "DB_ERROR", err.Error(), nil)
		return
	}
	if items == nil {
		items = []store.TaskRecord{}
	}
	WriteJSON(w, http.StatusOK, map[string]any{"items": items})
}

func (s *CoreServer) handleGetTask(w http.ResponseWriter, r *http.Request) {
	id := r.PathValue("id")
	rec, err := s.opts.Store.GetTask(r.Context(), id)
	if err != nil {
		WriteError(w, http.StatusNotFound, "TASK_NOT_FOUND", "任务不存在", nil)
		return
	}
	var logs string
	if s.opts.Tasks != nil {
		logs = s.opts.Tasks.ReadLog(rec)
	}
	WriteJSON(w, http.StatusOK, map[string]any{
		"task": rec,
		"logs": logs,
	})
}

func (s *CoreServer) handleAuditList(w http.ResponseWriter, r *http.Request) {
	q := r.URL.Query()
	page, _ := strconv.Atoi(q.Get("page"))
	if page < 1 {
		page = 1
	}
	size, _ := strconv.Atoi(q.Get("size"))
	if size < 1 || size > 100 {
		size = 20
	}
	entries, total, err := s.opts.Store.QueryAuditLogs(r.Context(), page, size, q.Get("action"), q.Get("result"))
	if err != nil {
		WriteError(w, http.StatusInternalServerError, "DB_ERROR", err.Error(), nil)
		return
	}
	if entries == nil {
		entries = []store.AuditEntry{}
	}
	WriteJSON(w, http.StatusOK, map[string]any{
		"items": entries,
		"total": total,
		"page":  page,
		"size":  size,
	})
}

func clientIPFromHeader(r *http.Request) string {
	if xff := strings.TrimSpace(r.Header.Get("X-Real-IP")); xff != "" {
		return xff
	}
	host, _, err := net.SplitHostPort(r.RemoteAddr)
	if err == nil && host != "" {
		return host
	}
	return "127.0.0.1"
}

type ErrorBody struct {
	Error ErrorDetail `json:"error"`
}

type ErrorDetail struct {
	Code    string         `json:"code"`
	Message string         `json:"message"`
	Detail  map[string]any `json:"detail"`
}

func WriteError(w http.ResponseWriter, status int, code, message string, detail map[string]any) {
	if detail == nil {
		detail = map[string]any{}
	}
	WriteJSON(w, status, ErrorBody{
		Error: ErrorDetail{
			Code:    code,
			Message: message,
			Detail:  detail,
		},
	})
}

func WriteJSON(w http.ResponseWriter, status int, payload any) {
	w.Header().Set("Content-Type", "application/json; charset=utf-8")
	w.WriteHeader(status)
	_ = json.NewEncoder(w).Encode(payload)
}
