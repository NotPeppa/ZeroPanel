package server

import (
	"bytes"
	"context"
	"crypto/tls"
	"crypto/x509"
	"encoding/json"
	"encoding/pem"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"strconv"
	"strings"
	"time"

	"github.com/NotPeppa/ZeroPanel/internal/config"
	"github.com/NotPeppa/ZeroPanel/internal/ipc"
	"github.com/NotPeppa/ZeroPanel/internal/mcp"
	"github.com/NotPeppa/ZeroPanel/internal/security"
)

func isTakeoverProtectedPath(p string) bool {
	protectedPrefixes := []string{
		"/api/v1/lifecycle/uninstall",
		"/api/v1/lifecycle/restore",
		"/api/v1/lifecycle/backups",
		"/api/v1/lifecycle/update/apply",
		"/api/v1/lifecycle/rollback",
		"/api/v1/auth/password",
		"/api/v1/auth/username",
		"/api/v1/security/2fa",
		"/api/v1/security/oidc",
		"/api/v1/sessions",
		"/api/v1/api-keys",
		"/api/v1/settings/panel",
		"/api/v1/nodes/join-tokens",
		"/api/v1/nodes/role",
		"/api/v1/nodes/batch-upgrade",
		"/api/v1/notify/channels",
	}
	for _, pref := range protectedPrefixes {
		if p == pref || strings.HasPrefix(p, pref+"/") {
			return true
		}
	}
	// Block revoking cluster nodes (DELETE /api/v1/nodes/{id}) for non-"*" keys.
	if strings.HasPrefix(p, "/api/v1/nodes/") {
		rest := strings.TrimPrefix(p, "/api/v1/nodes/")
		if rest != "" && !strings.Contains(rest, "/") {
			return true
		}
	}
	return false
}

func isInteractiveShellOrWSPath(p string) bool {
	return strings.Contains(p, "/ws/") ||
		strings.HasSuffix(p, "/terminal/prepare") ||
		strings.Contains(p, "/terminal/") ||
		strings.HasSuffix(p, "/exec/prepare")
}

func isSecretReadPath(p string) bool {
	return strings.Contains(p, "/secrets") ||
		strings.HasSuffix(p, "/reveal") ||
		p == "/api/v1/api-keys" ||
		strings.HasPrefix(p, "/api/v1/api-keys/") ||
		strings.HasPrefix(p, "/api/v1/lifecycle/backups") ||
		strings.HasPrefix(p, "/api/v1/security/oidc") ||
		strings.HasPrefix(p, "/api/v1/notify/channels") ||
		strings.HasPrefix(p, "/api/v1/sessions")
}

// isAllowedMCPReadPath enforces an explicit read-only allowlist for `mcp:read` REST GET requests.
// Direct REST file reads (/files/*) are denied; only vetted MCP internal relays may reach /files/list and /files/content.
func isAllowedMCPReadPath(p string, isInternalMCPRelay bool) bool {
	switch p {
	case "/api/v1/auth/me",
		"/api/v1/nodes",
		"/api/v1/modules",
		"/api/v1/tasks",
		"/api/v1/audit",
		"/api/v1/lifecycle/update/status":
		return true
	}
	if strings.HasPrefix(p, "/api/v1/tasks/") {
		return true
	}
	if !strings.HasPrefix(p, "/api/v1/nodes/") {
		return false
	}
	rest := strings.TrimPrefix(p, "/api/v1/nodes/")
	slash := strings.IndexByte(rest, '/')
	if slash <= 0 {
		return false
	}
	sub := rest[slash:]
	switch sub {
	case "/overview",
		"/monitor/history",
		"/plugins/summary",
		"/apps",
		"/processes",
		"/ports",
		"/services",
		"/webserver",
		"/sites",
		"/certs",
		"/docker/status",
		"/docker/containers",
		"/docker/compose",
		"/docker/images",
		"/docker/networks",
		"/docker/volumes",
		"/firewall",
		"/fail2ban/status",
		"/databases/engines",
		"/databases",
		"/ftp/status",
		"/cron/jobs",
		"/tasks",
		"/php",
		"/netopt/status":
		return true
	}
	if strings.HasPrefix(sub, "/tasks/") ||
		(strings.HasPrefix(sub, "/services/") && strings.HasSuffix(sub, "/logs")) ||
		(strings.HasPrefix(sub, "/docker/containers/") && strings.HasSuffix(sub, "/logs")) {
		return true
	}
	if isInternalMCPRelay && (sub == "/files/list" || sub == "/files/content") {
		return true
	}
	return false
}

// checkAPIKeyScopeForRequest enforces `mcp:read` vs `mcp:ops` vs `*` scope boundaries at the Gateway `/_auth/check` gate.
func checkAPIKeyScopeForRequest(rawScopesJSON, method, reqPath string) error {
	return checkAPIKeyScopeForRequestWithOpts(rawScopesJSON, method, reqPath, false, false)
}

func checkAPIKeyScopeForRequestWithOpts(rawScopesJSON, method, reqPath string, isWebSocket, isInternalMCPRelay bool) error {
	scopes := mcp.ParseScopes(rawScopesJSON)
	if mcp.ScopesAllowFullAdminTakeover(scopes) {
		return nil
	}
	// Never allow restricted API keys (mcp:read / mcp:ops) to open interactive WebSocket terminals or container exec sessions.
	if isWebSocket || isInteractiveShellOrWSPath(reqPath) {
		return fmt.Errorf("当前 API Key 权限域禁止访问 WebSocket 或交互式终端接口")
	}
	// Non-"*" keys (mcp:read and mcp:ops) are never allowed to perform panel takeover/credential/uninstall REST mutations
	if isTakeoverProtectedPath(reqPath) && method != http.MethodGet && method != http.MethodHead {
		return fmt.Errorf("当前 API Key 权限域禁止执行面板高危凭据或卸载操作")
	}

	if mcp.ScopesAllowWrite(scopes) {
		return nil // mcp:ops allowed for operational endpoints & /api/v1/mcp
	}

	// Strict Read-Only (`mcp:read`) key:
	if reqPath == "/api/v1/mcp" {
		return nil // JSON-RPC 2.0 over POST; tool-level read-only guard enforced inside mcp.Server
	}
	if method != http.MethodGet && method != http.MethodHead {
		return fmt.Errorf("当前 API Key 仅为只读巡检权限 (mcp:read)，禁止调用写接口 (%s %s)", method, reqPath)
	}
	if isSecretReadPath(reqPath) {
		return fmt.Errorf("当前只读巡检 API Key (mcp:read) 禁止读取明文密钥或备份归档")
	}
	if !isAllowedMCPReadPath(reqPath, isInternalMCPRelay) {
		return fmt.Errorf("当前只读巡检 API Key (mcp:read) 未授权访问接口 (%s %s)", method, reqPath)
	}
	return nil
}

func (s *CoreServer) newMCPServer() *mcp.Server {
	resolveCaller := func(r *http.Request) (mcp.CallerInfo, error) {
		// 1. Local root CLI (`/_cli/mcp` over core.sock SO_PEERCRED)
		if r.URL.Path == "/_cli/mcp" {
			adminName := "root"
			if u, err := s.opts.Store.GetPrimaryAdmin(r.Context()); err == nil && u.Username != "" {
				adminName = u.Username
			}
			return mcp.CallerInfo{
				Username:   adminName,
				KeyName:    "local-cli",
				ClientIP:   "127.0.0.1",
				AllowWrite: true,
			}, nil
		}

		// 2. Gateway-verified request (`/api/v1/mcp`)
		claims, ok := ClaimsFromContext(r.Context())
		if !ok {
			return mcp.CallerInfo{}, fmt.Errorf("unauthorized MCP request")
		}
		info := mcp.CallerInfo{
			Username:   claims.Username,
			ClientIP:   claims.ClientIP,
			AllowWrite: true,
		}
		if strings.HasPrefix(claims.SessionID, "apikey:") {
			idStr := strings.TrimPrefix(claims.SessionID, "apikey:")
			if keyID, err := strconv.ParseInt(idStr, 10, 64); err == nil {
				apiKey, err := s.opts.Store.GetAPIKeyByID(r.Context(), keyID)
				if err != nil {
					return mcp.CallerInfo{}, fmt.Errorf("API key revoked or not found")
				}
				info.KeyName = apiKey.Name
				scopes := mcp.ParseScopes(apiKey.Scopes)
				info.AllowWrite = mcp.ScopesAllowWrite(scopes)
			}
		}
		return info, nil
	}

	dispatch := func(ctx context.Context, origReq *http.Request, nodeID, method, apiPath string, query url.Values, body any) (int, []byte, error) {
		if nodeID == "" {
			nodeID = "local"
		}

		// Remote Agent node in a Master cluster -> forward through local Gateway so yamux reverse tunnel handles it transparently
		if nodeID != "local" {
			return s.dispatchRemoteNodeViaGateway(ctx, origReq, nodeID, method, apiPath, query, body)
		}

		var bodyReader io.Reader
		if body != nil {
			encoded, err := json.Marshal(body)
			if err != nil {
				return 0, nil, err
			}
			bodyReader = bytes.NewReader(encoded)
		}

		fullTarget := apiPath
		if len(query) > 0 {
			fullTarget += "?" + query.Encode()
		}
		subReq := httptest.NewRequest(method, fullTarget, bodyReader).WithContext(ctx)
		if body != nil {
			subReq.Header.Set("Content-Type", "application/json")
		}

		// Issue fresh single-use internal Ed25519 identity token for in-process mux dispatch
		var uid int64 = 1
		uname := "admin"
		sessID := "cli:mcp"
		clientIP := "127.0.0.1"
		var scopes []string
		reverified := true
		if claims, ok := ClaimsFromContext(origReq.Context()); ok {
			uid = claims.UserID
			uname = claims.Username
			sessID = claims.SessionID
			scopes = claims.Scopes
			reverified = claims.Reverified
			if claims.ClientIP != "" {
				clientIP = claims.ClientIP
			}
		} else if u, err := s.opts.Store.GetPrimaryAdmin(ctx); err == nil {
			uid = u.ID
			uname = u.Username
		}

		reqID, err := security.RandomToken(16)
		if err != nil {
			return 0, nil, err
		}
		tok, err := s.opts.Issuer.Issue(ipc.IdentityClaims{
			RequestID:  reqID,
			NodeID:     "local",
			UserID:     uid,
			Username:   uname,
			SessionID:  sessID,
			Scopes:     scopes,
			Reverified: reverified,
			Method:     method,
			Path:       apiPath,
			ClientIP:   clientIP,
		}, time.Now())
		if err != nil {
			return 0, nil, err
		}
		subReq.Header.Set(ipc.HeaderIdentityToken, tok)

		rec := httptest.NewRecorder()
		s.mux.ServeHTTP(rec, subReq)
		return rec.Code, rec.Body.Bytes(), nil
	}

	audit := func(ctx context.Context, actor, clientIP, action, target, result, detail string) {
		if s.opts.Store != nil {
			_ = s.opts.Store.WriteAudit(ctx, actor, clientIP, action, target, result, detail)
		}
	}

	return mcp.NewServer(dispatch, audit, resolveCaller)
}

// resolveLocalGatewayDialAddr returns the local host:port Core should dial to reach its own Gateway.
func resolveLocalGatewayDialAddr(cfg config.Config) string {
	listen := strings.TrimSpace(cfg.Server.Listen)
	host := "127.0.0.1"
	switch listen {
	case "", "0.0.0.0":
		host = "127.0.0.1"
	case "::", "[::]":
		host = "::1"
	default:
		host = strings.Trim(listen, "[]")
	}
	return net.JoinHostPort(host, strconv.Itoa(cfg.Server.Port))
}

// buildLocalGatewayTLSConfig configures TLS verification when Core dials its own local Gateway by IP.
// ACME/custom/self-signed panel certificates are often issued for cfg.Server.Domain rather than 127.0.0.1,
// so when cfg.TLSCertPath() is readable we pin the exact leaf certificate bytes instead of relying on IP SANs.
func buildLocalGatewayTLSConfig(cfg config.Config) *tls.Config {
	tlsCfg := &tls.Config{
		MinVersion: tls.VersionTLS12,
	}
	if certPEM, err := os.ReadFile(cfg.TLSCertPath()); err == nil {
		var expectedLeaf []byte
		rest := certPEM
		for len(rest) > 0 {
			var block *pem.Block
			block, rest = pem.Decode(rest)
			if block == nil {
				break
			}
			if block.Type == "CERTIFICATE" && len(block.Bytes) > 0 {
				expectedLeaf = block.Bytes
				break
			}
		}
		if len(expectedLeaf) > 0 {
			tlsCfg.InsecureSkipVerify = true
			tlsCfg.VerifyPeerCertificate = func(rawCerts [][]byte, _ [][]*x509.Certificate) error {
				if len(rawCerts) == 0 || !bytes.Equal(rawCerts[0], expectedLeaf) {
					return errors.New("local gateway TLS certificate mismatch")
				}
				return nil
			}
			return tlsCfg
		}
	}
	tlsCfg.InsecureSkipVerify = true
	return tlsCfg
}

// DispatchRemoteNode forwards an authenticated HTTP JSON request from Master Core through its local Gateway
// tunnel to a target Agent node. origReq may be nil for background or CLI-initiated sync operations.
func (s *CoreServer) DispatchRemoteNode(ctx context.Context, origReq *http.Request, nodeID, method, apiPath string, body any) (int, []byte, error) {
	return s.dispatchRemoteNodeViaGateway(ctx, origReq, nodeID, method, apiPath, nil, body)
}

func (s *CoreServer) dispatchRemoteNodeViaGateway(ctx context.Context, origReq *http.Request, nodeID, method, apiPath string, query url.Values, body any) (int, []byte, error) {
	cfgSnap := s.settings.CurrentConfig()
	if cfgSnap.Node.Role != "master" {
		return 0, nil, fmt.Errorf("current node is in %q role (must be 'master' to target remote node)", cfgSnap.Node.Role)
	}

	scheme := "https"
	if cfgSnap.Server.TLSMode == "off" {
		scheme = "http"
	}
	dialAddr := resolveLocalGatewayDialAddr(cfgSnap)
	baseURL := fmt.Sprintf("%s://%s%s%s", scheme, dialAddr, cfgSnap.Server.Entry, apiPath)
	if len(query) > 0 {
		baseURL += "?" + query.Encode()
	}

	var bodyReader io.Reader
	if body != nil {
		raw, err := json.Marshal(body)
		if err != nil {
			return 0, nil, err
		}
		bodyReader = bytes.NewReader(raw)
	}

	req, err := http.NewRequestWithContext(ctx, method, baseURL, bodyReader)
	if err != nil {
		return 0, nil, err
	}
	if body != nil {
		req.Header.Set("Content-Type", "application/json")
	}

	var uid int64 = 1
	uname := "admin"
	sessID := "cli:mcp"
	clientIP := "127.0.0.1"
	var scopes []string
	reverified := true
	if origReq != nil {
		if claims, ok := ClaimsFromContext(origReq.Context()); ok {
			uid = claims.UserID
			uname = claims.Username
			sessID = claims.SessionID
			scopes = claims.Scopes
			reverified = claims.Reverified
			if claims.ClientIP != "" {
				clientIP = claims.ClientIP
			}
		} else if u, err := s.opts.Store.GetPrimaryAdmin(ctx); err == nil {
			uid = u.ID
			uname = u.Username
		}
	} else if u, err := s.opts.Store.GetPrimaryAdmin(ctx); err == nil {
		uid = u.ID
		uname = u.Username
	}
	reqID, err := security.RandomToken(16)
	if err != nil {
		return 0, nil, err
	}
	relayTok, err := s.opts.Issuer.Issue(ipc.IdentityClaims{
		RequestID:  reqID,
		NodeID:     "local",
		UserID:     uid,
		Username:   uname,
		SessionID:  sessID,
		Scopes:     scopes,
		Reverified: reverified,
		Method:     method,
		Path:       apiPath,
		ClientIP:   clientIP,
	}, time.Now())
	if err != nil {
		return 0, nil, err
	}
	req.Header.Set(ipc.HeaderInternalMCPToken, relayTok)

	transport := &http.Transport{}
	if scheme == "https" {
		transport.TLSClientConfig = buildLocalGatewayTLSConfig(cfgSnap)
	}
	defer transport.CloseIdleConnections()

	cli := &http.Client{
		Timeout:   30 * time.Second,
		Transport: transport,
	}
	resp, err := cli.Do(req)
	if err != nil {
		return 0, nil, fmt.Errorf("forward MCP call to remote node %q via gateway (%s) failed: %w", nodeID, dialAddr, err)
	}
	defer resp.Body.Close()
	respBytes, err := io.ReadAll(io.LimitReader(resp.Body, 4*1024*1024))
	return resp.StatusCode, respBytes, err
}
