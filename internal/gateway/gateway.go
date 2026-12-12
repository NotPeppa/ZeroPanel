package gateway

import (
	"bytes"
	"context"
	"crypto/tls"
	"crypto/x509"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"log/slog"
	"net"
	"net/http"
	"net/http/httputil"
	"os"
	"os/signal"
	"path"
	"strings"
	"sync"
	"sync/atomic"
	"syscall"
	"time"

	"github.com/NotPeppa/ZeroPanel/internal/auth"
	"github.com/NotPeppa/ZeroPanel/internal/config"
	"github.com/NotPeppa/ZeroPanel/internal/ipc"
	"github.com/NotPeppa/ZeroPanel/internal/node"
	"github.com/NotPeppa/ZeroPanel/internal/security"
	"github.com/NotPeppa/ZeroPanel/internal/server"
	"github.com/NotPeppa/ZeroPanel/internal/webui"
)

type Gateway struct {
	cfgSnap        atomic.Pointer[config.Config]
	logger         *slog.Logger
	coreTrans      *http.Transport
	coreHTTP       *http.Client
	proxy          *httputil.ReverseProxy
	tunnelHub      *node.TunnelHub
	tlsFingerprint string
	uiFS           fs.FS
	indexHTML      []byte

	rateMu            sync.Mutex
	ipRates           map[string]*coarseWindow
	lastProxyWarnUnix atomic.Int64
}

type coarseWindow struct {
	count   int
	resetAt time.Time
}

func New(cfg *config.Config, logger *slog.Logger) (*Gateway, error) {
	distFS, err := webui.DistFS()
	if err != nil {
		return nil, fmt.Errorf("load embedded webui: %w", err)
	}
	indexBytes, err := fs.ReadFile(distFS, "index.html")
	if err != nil {
		return nil, fmt.Errorf("read embedded index.html: %w", err)
	}

	sockPath := cfg.CoreSocketPath()
	transport := &http.Transport{
		DialContext: func(ctx context.Context, _, _ string) (net.Conn, error) {
			var d net.Dialer
			return d.DialContext(ctx, "unix", sockPath)
		},
		MaxIdleConns:          64,
		IdleConnTimeout:       60 * time.Second,
		DisableCompression:    true,
		ResponseHeaderTimeout: 60 * time.Second,
	}

	gw := &Gateway{
		logger:    logger,
		coreTrans: transport,
		coreHTTP: &http.Client{
			Transport: transport,
			Timeout:   10 * time.Second,
		},
		uiFS:      distFS,
		indexHTML: indexBytes,
		ipRates:   make(map[string]*coarseWindow),
	}
	gw.UpdateConfig(cfg)
	gw.tunnelHub = node.NewTunnelHub(gw.coreHTTP, logger)

	gw.proxy = &httputil.ReverseProxy{
		Director: func(req *http.Request) {
			req.URL.Scheme = "http"
			req.URL.Host = "core"
			req.Header.Set(ipc.HeaderPeerRole, "gateway")
		},
		Transport: transport,
		ErrorHandler: func(w http.ResponseWriter, r *http.Request, err error) {
			logger.Error("core reverse proxy error", "path", r.URL.Path, "err", err)
			server.WriteError(w, http.StatusBadGateway, "CORE_UNAVAILABLE", "core service unavailable", nil)
		},
	}

	return gw, nil
}

func (g *Gateway) TunnelHub() *node.TunnelHub {
	return g.tunnelHub
}

// UpdateConfig atomically swaps the gateway's active config snapshot without racing with in-flight HTTP requests.
func (g *Gateway) UpdateConfig(next *config.Config) {
	var copyCfg config.Config
	if next != nil {
		copyCfg = *next
	}
	g.cfgSnap.Store(&copyCfg)
}

func (g *Gateway) currentConfig() *config.Config {
	return g.cfgSnap.Load()
}

// RunChild runs `zp _gateway`, inheriting TCP listener on fd=3 from Core (standalone/master)
// or operating as an outbound reverse-tunnel client without any listening port when role=agent (§5.1 & §15.1).
func RunChild(cfgPath string) error {
	if err := applyProcessConstraints(); err != nil {
		return fmt.Errorf("apply gateway sandbox constraints: %w", err)
	}

	cfg, err := config.Load(cfgPath)
	if err != nil {
		return err
	}
	logger := slog.New(slog.NewTextHandler(os.Stderr, &slog.HandlerOptions{Level: slog.LevelInfo}))

	ctx, stop := signal.NotifyContext(context.Background(), syscall.SIGINT, syscall.SIGTERM)
	defer stop()

	if cfg.Node.Role == "agent" {
		logger.Info("agent gateway tunnel worker started", "pid", os.Getpid(), "uid", os.Geteuid(), "node", cfg.Node.ID)
		return node.RunAgentTunnelLoop(ctx, cfg, logger)
	}

	listenerFile := os.NewFile(3, "zp-inherited-listener")
	if listenerFile == nil {
		return errors.New("missing inherited listener on fd 3")
	}
	baseLn, err := net.FileListener(listenerFile)
	_ = listenerFile.Close()
	if err != nil {
		return fmt.Errorf("reconstruct inherited listener: %w", err)
	}

	ln, fingerprint, err := wrapTLSIfConfigured(baseLn, cfg)
	if err != nil {
		_ = baseLn.Close()
		return err
	}

	gw, err := New(cfg, logger)
	if err != nil {
		_ = ln.Close()
		return err
	}

	gw.tlsFingerprint = fingerprint
	go gw.runWebsiteProbes(ctx)

	httpSrv := &http.Server{
		Handler:           gw,
		ReadHeaderTimeout: 10 * time.Second,
		IdleTimeout:       90 * time.Second,
	}

	errCh := make(chan error, 1)
	go func() {
		logger.Info("gateway started", "pid", os.Getpid(), "uid", os.Geteuid(), "tls", cfg.Server.TLSMode, "entry", cfg.Server.Entry)
		if err := httpSrv.Serve(ln); err != nil && !errors.Is(err, http.ErrServerClosed) {
			errCh <- err
		}
		close(errCh)
	}()

	select {
	case <-ctx.Done():
		shutCtx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
		defer cancel()
		return httpSrv.Shutdown(shutCtx)
	case err := <-errCh:
		return err
	}
}

func wrapTLSIfConfigured(ln net.Listener, cfg *config.Config) (net.Listener, string, error) {
	if cfg.Server.TLSMode == "off" {
		return ln, "", nil
	}
	cert, err := tls.LoadX509KeyPair(cfg.TLSCertPath(), cfg.TLSKeyPath())
	if err != nil {
		return nil, "", fmt.Errorf("load gateway TLS keypair: %w", err)
	}
	tlsCfg := &tls.Config{
		MinVersion:   tls.VersionTLS12,
		Certificates: []tls.Certificate{cert},
	}
	// Accept optional mTLS client certs from Agent tunnels without prompting browsers (§15.2)
	if caPEM, err := os.ReadFile(cfg.ClusterCACertPath()); err == nil {
		pool := x509.NewCertPool()
		if pool.AppendCertsFromPEM(caPEM) {
			tlsCfg.ClientCAs = pool
			tlsCfg.ClientAuth = tls.VerifyClientCertIfGiven
		}
	}
	return tls.NewListener(ln, tlsCfg), node.CertDERFingerprintHex(cert.Certificate[0]), nil
}

// ServeHTTP enforces safety entry prefix, static UI serving, and auth_request + reverse proxy to Core.
func (g *Gateway) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	cfg := g.currentConfig()
	entry := cfg.Server.Entry // e.g., "/a8f3k2x9q7"
	reqPath := r.URL.Path

	// Decoupled stealth Agent endpoints (do NOT require or expose the admin Web safety entry!):
	// Any probe missing a valid Cluster-CA tunnel proof or an active unconsumed 15m join token receives
	// a bare empty 404 with zero fingerprinting headers — byte-for-byte identical to unknown paths.
	if reqPath == node.MasterChallengePath || reqPath == entry+node.MasterChallengePath {
		g.tunnelHub.HandleMasterChallenge(w, r, g.tlsFingerprint)
		return
	}
	if reqPath == "/_tunnel/ws" {
		if strings.TrimSpace(r.Header.Get(node.HeaderTunnelNodeID)) == "" ||
			strings.TrimSpace(r.Header.Get(node.HeaderTunnelCertB64)) == "" ||
			strings.TrimSpace(r.Header.Get(node.HeaderTunnelProof)) == "" {
			w.WriteHeader(http.StatusNotFound)
			return
		}
		clientIP, _ := g.resolveClientIP(r, cfg)
		g.tunnelHub.HandleIncomingWSWithMode(w, r, clientIP, true)
		return
	}
	if reqPath == "/api/v1/nodes/enroll" {
		if r.Method != http.MethodPost || strings.TrimSpace(r.Header.Get(node.HeaderEnrollToken)) == "" {
			w.WriteHeader(http.StatusNotFound)
			return
		}
		clientIP, _ := g.resolveClientIP(r, cfg)
		g.handleStealthEnroll(w, r, clientIP)
		return
	}

	// §10.1 & §11: Every path (UI and API) MUST carry the safety entry prefix.
	// Any non-matching path immediately returns an empty 404 with zero fingerprinting.
	if reqPath != entry && !strings.HasPrefix(reqPath, entry+"/") {
		w.WriteHeader(http.StatusNotFound)
		return
	}

	// Security response headers
	w.Header().Set("X-Content-Type-Options", "nosniff")
	w.Header().Set("X-Frame-Options", "DENY")
	w.Header().Set("Referrer-Policy", "no-referrer")

	// Canonicalize bare /{entry} -> /{entry}/ so relative asset & router paths resolve cleanly.
	if reqPath == entry && (r.Method == http.MethodGet || r.Method == http.MethodHead) {
		target := entry + "/"
		if r.URL.RawQuery != "" {
			target += "?" + r.URL.RawQuery
		}
		http.Redirect(w, r, target, http.StatusMovedPermanently)
		return
	}

	subPath := strings.TrimPrefix(reqPath, entry)
	if subPath == "" {
		subPath = "/"
	}
	clientIP, hasProxyHdrs := g.resolveClientIP(r, cfg)

	// Agent mTLS/cert-authenticated reverse tunnel endpoint (§15.2)
	if subPath == "/_tunnel/ws" {
		g.tunnelHub.HandleIncomingWS(w, r, clientIP)
		return
	}

	// API and WebSocket routes -> Core or Remote Agent Tunnel (§15.3)
	if strings.HasPrefix(subPath, "/api/") || strings.HasPrefix(subPath, "/ws/") {
		g.handleAPIOrWS(w, r, subPath, clientIP, hasProxyHdrs)
		return
	}

	// SPA Static UI routes (GET / HEAD only)
	if r.Method != http.MethodGet && r.Method != http.MethodHead {
		w.WriteHeader(http.StatusMethodNotAllowed)
		return
	}
	g.serveSPA(w, r, subPath)
}

func (g *Gateway) handleStealthEnroll(w http.ResponseWriter, r *http.Request, clientIP string) {
	if !g.allowCoarseLoginAttempt(clientIP) {
		w.WriteHeader(http.StatusNotFound)
		return
	}
	bodyBytes, err := io.ReadAll(io.LimitReader(r.Body, 64*1024))
	if err != nil || len(bodyBytes) == 0 {
		w.WriteHeader(http.StatusNotFound)
		return
	}
	coreReq, err := http.NewRequestWithContext(r.Context(), http.MethodPost, "http://core/api/v1/nodes/enroll", bytes.NewReader(bodyBytes))
	if err != nil {
		w.WriteHeader(http.StatusNotFound)
		return
	}
	coreReq.Header.Set("Content-Type", "application/json")
	coreReq.Header.Set(ipc.HeaderPeerRole, "gateway")
	coreReq.Header.Set("X-Real-IP", clientIP)
	coreReq.Header.Set(node.HeaderStealthAgentRoute, "1")
	coreReq.Header.Set(node.HeaderEnrollToken, r.Header.Get(node.HeaderEnrollToken))

	resp, err := g.coreHTTP.Do(coreReq)
	if err != nil {
		w.WriteHeader(http.StatusNotFound)
		return
	}
	defer resp.Body.Close()

	if resp.StatusCode == http.StatusNotFound {
		w.WriteHeader(http.StatusNotFound)
		return
	}

	w.Header().Set("X-Content-Type-Options", "nosniff")
	w.Header().Set("X-Frame-Options", "DENY")
	w.Header().Set("Referrer-Policy", "no-referrer")
	if ct := resp.Header.Get("Content-Type"); ct != "" {
		w.Header().Set("Content-Type", ct)
	}
	w.WriteHeader(resp.StatusCode)
	_, _ = io.Copy(w, io.LimitReader(resp.Body, 256*1024))
}

func (g *Gateway) resolveClientIP(r *http.Request, cfg *config.Config) (string, bool) {
	hasProxyHdrs := strings.TrimSpace(r.Header.Get("X-Real-IP")) != "" ||
		strings.TrimSpace(r.Header.Get("X-Forwarded-For")) != "" ||
		strings.TrimSpace(r.Header.Get("CF-Connecting-IP")) != ""
	trustProxy := cfg != nil && cfg.Server.TrustLoopbackProxy
	ipStr := security.ExtractRealClientIPWithTrust(r, trustProxy)
	if hasProxyHdrs && !trustProxy {
		if parsed := net.ParseIP(ipStr); parsed != nil && parsed.IsLoopback() {
			nowSec := time.Now().Unix()
			prev := g.lastProxyWarnUnix.Load()
			if nowSec-prev >= 300 && g.lastProxyWarnUnix.CompareAndSwap(prev, nowSec) {
				g.logger.Warn("ignored proxy forwarding headers from loopback peer because trust_loopback_proxy=false; enable server.trust_loopback_proxy=true if running behind local Nginx/Caddy/cloudflared")
			}
		}
	}
	return ipStr, hasProxyHdrs
}

func (g *Gateway) handleAPIOrWS(w http.ResponseWriter, r *http.Request, subPath, clientIP string, hasProxyHdrs bool) {
	isWS := strings.EqualFold(r.Header.Get("Upgrade"), "websocket")
	// Guard WebSocket upgrades against Cross-Site WebSocket Hijacking (CSWSH).
	if isWS {
		if origin := r.Header.Get("Origin"); origin != "" && !sameOriginHost(origin, r.Host) {
			server.WriteError(w, http.StatusForbidden, "ORIGIN_MISMATCH", "cross-origin WebSocket request denied", nil)
			return
		}
	}

	// Public session, OIDC SSO & agent enrollment bootstrap endpoints do not require an existing session token.
	isPublicAuthRoute := subPath == "/api/v1/auth/login" ||
		subPath == "/api/v1/auth/logout" ||
		subPath == "/api/v1/auth/providers" ||
		subPath == "/api/v1/auth/oidc/start" ||
		subPath == "/api/v1/auth/oidc/callback" ||
		subPath == "/api/v1/nodes/enroll"
	if isPublicAuthRoute {
		isRateLimitedRoute := subPath == "/api/v1/auth/login" ||
			subPath == "/api/v1/auth/oidc/start" ||
			subPath == "/api/v1/auth/oidc/callback" ||
			subPath == "/api/v1/nodes/enroll"
		if isRateLimitedRoute && !g.allowCoarseLoginAttempt(clientIP) {
			server.WriteError(w, http.StatusTooManyRequests, "GATEWAY_RATE_LIMITED", "请求过于频繁，请稍后再试", nil)
			return
		}
		cfg := g.currentConfig()
		proto := "https"
		if cfg.Server.TLSMode == "off" && !strings.EqualFold(r.Header.Get("X-Forwarded-Proto"), "https") {
			proto = "http"
		}
		outReq := r.Clone(r.Context())
		outReq.URL.Path = subPath
		outReq.RequestURI = ""
		outReq.Header.Set("X-Real-IP", clientIP)
		if hasProxyHdrs {
			outReq.Header.Set("X-ZP-Has-Proxy-Headers", "1")
		} else {
			outReq.Header.Del("X-ZP-Has-Proxy-Headers")
		}
		outReq.Header.Set("X-ZP-Entry", cfg.Server.Entry)
		outReq.Header.Set("X-ZP-Proto", proto)
		outReq.Header.Del(ipc.HeaderIdentityToken)
		outReq.Header.Del(ipc.HeaderInternalMCPToken)
		g.proxy.ServeHTTP(w, outReq)
		return
	}

	// Step 1 (§5.2 Rule 3): Perform auth subrequest `/_auth/check` to Core.
	reqID, err := security.RandomToken(16)
	if err != nil {
		server.WriteError(w, http.StatusInternalServerError, "RNG_ERROR", "failed to generate request id", nil)
		return
	}
	nodeID := extractNodeID(subPath)

	checkPayload, _ := json.Marshal(server.AuthCheckRequest{
		RequestID:       reqID,
		NodeID:          nodeID,
		Method:          r.Method,
		Path:            subPath,
		ClientIP:        clientIP,
		CSRFToken:       r.Header.Get(auth.HeaderCSRFToken),
		IsWebSocket:     isWS,
		HasProxyHeaders: hasProxyHdrs,
	})
	checkReq, err := http.NewRequestWithContext(r.Context(), http.MethodPost, "http://core/_auth/check", bytes.NewReader(checkPayload))
	if err != nil {
		server.WriteError(w, http.StatusInternalServerError, "INTERNAL_ERROR", err.Error(), nil)
		return
	}
	checkReq.Header.Set("Content-Type", "application/json")
	checkReq.Header.Set(ipc.HeaderPeerRole, "gateway")
	if cookieHdr := r.Header.Get("Cookie"); cookieHdr != "" {
		checkReq.Header.Set("Cookie", cookieHdr)
	}
	if authzHdr := r.Header.Get("Authorization"); authzHdr != "" {
		checkReq.Header.Set("Authorization", authzHdr)
	}
	if internalMCP := r.Header.Get(ipc.HeaderInternalMCPToken); internalMCP != "" {
		checkReq.Header.Set(ipc.HeaderInternalMCPToken, internalMCP)
	}

	checkResp, err := g.coreHTTP.Do(checkReq)
	if err != nil {
		g.logger.Error("auth subrequest failed", "err", err)
		server.WriteError(w, http.StatusBadGateway, "CORE_UNAVAILABLE", "core auth service unavailable", nil)
		return
	}
	defer checkResp.Body.Close()

	if checkResp.StatusCode != http.StatusOK {
		w.Header().Set("Content-Type", "application/json; charset=utf-8")
		w.WriteHeader(checkResp.StatusCode)
		_, _ = io.Copy(w, io.LimitReader(checkResp.Body, 16384))
		return
	}

	var authRes server.AuthCheckResponse
	if err := json.NewDecoder(checkResp.Body).Decode(&authRes); err != nil || authRes.Token == "" {
		server.WriteError(w, http.StatusBadGateway, "BAD_AUTH_RESPONSE", "invalid auth check response", nil)
		return
	}

	if r.Method == http.MethodGet && subPath == "/api/v1/nodes" && r.URL.Query().Get("refresh") == "1" {
		g.tunnelHub.RefreshOnlineTelemetry(r.Context(), 4*time.Second)
	}

	// Step 2 (§5.2 Rule 3 & §15.3): Proxy streaming request with short-lived signed identity token
	// either to local Core (`nodeID == "local"`) or over yamux reverse tunnel to target Agent!
	outReq := r.Clone(r.Context())
	outReq.URL.Path = subPath
	outReq.RequestURI = ""
	outReq.Header.Set("X-Real-IP", clientIP)
	outReq.Header.Set(ipc.HeaderIdentityToken, authRes.Token)
	outReq.Header.Set(ipc.HeaderRequestID, reqID)
	outReq.Header.Del(ipc.HeaderInternalMCPToken)

	if nodeID != "" && nodeID != "local" {
		// Strip Master admin session/API credentials so a compromised managed Agent
		// can never harvest browser cookies, CSRF tokens, or Bearer API keys.
		// Target Agents authenticate strictly via the node-scoped Ed25519 identity token.
		outReq.Header.Del("Cookie")
		outReq.Header.Del("Authorization")
		outReq.Header.Del(auth.HeaderCSRFToken)
		outReq.Header.Del(ipc.HeaderInternalMCPToken)
		outReq.Header.Del("X-ZP-Entry")
		outReq.Header.Del("X-ZP-Proto")
		g.tunnelHub.ProxyToNode(nodeID, w, outReq)
		return
	}
	g.proxy.ServeHTTP(w, outReq)
}

func (g *Gateway) serveSPA(w http.ResponseWriter, r *http.Request, subPath string) {
	cleaned := strings.TrimPrefix(path.Clean("/"+subPath), "/")
	if cleaned != "" && cleaned != "index.html" {
		if f, err := g.uiFS.Open(cleaned); err == nil {
			defer f.Close()
			if st, err := f.Stat(); err == nil && !st.IsDir() {
				if strings.HasPrefix(cleaned, "assets/") {
					w.Header().Set("Cache-Control", "public, max-age=31536000, immutable")
				}
				if rs, ok := f.(io.ReadSeeker); ok {
					http.ServeContent(w, r, st.Name(), st.ModTime(), rs)
					return
				}
			}
		}
	}

	// Fallback to index.html for SPA client-side routing, injecting runtime entry base.
	entry := g.currentConfig().Server.Entry
	w.Header().Set("Content-Type", "text/html; charset=utf-8")
	w.Header().Set("Cache-Control", "no-store")
	headInject := fmt.Sprintf(`<head><base href="%s/"><script>window.__ZP_ENTRY__=%q;</script>`, entry, entry)
	injected := bytes.Replace(g.indexHTML, []byte("<head>"), []byte(headInject), 1)
	w.WriteHeader(http.StatusOK)
	if r.Method != http.MethodHead {
		_, _ = w.Write(injected)
	}
}

func (g *Gateway) allowCoarseLoginAttempt(ip string) bool {
	now := time.Now()
	g.rateMu.Lock()
	defer g.rateMu.Unlock()

	if len(g.ipRates) > 4096 {
		for k, v := range g.ipRates {
			if now.After(v.resetAt) {
				delete(g.ipRates, k)
			}
		}
	}
	win, ok := g.ipRates[ip]
	if !ok || now.After(win.resetAt) {
		g.ipRates[ip] = &coarseWindow{count: 1, resetAt: now.Add(time.Minute)}
		return true
	}
	win.count++
	return win.count <= 20 // Coarse gateway guard: max 20 login requests/min per IP before hitting Core
}

func extractNodeID(subPath string) string {
	const prefix = "/api/v1/nodes/"
	if strings.HasPrefix(subPath, prefix) {
		rest := strings.TrimPrefix(subPath, prefix)
		// Only `/api/v1/nodes/{id}/<subresource>` targets a specific node's module;
		// top-level `/api/v1/nodes/{id}` or `/api/v1/nodes/join-tokens` stays on Master Core ("local").
		if idx := strings.IndexByte(rest, '/'); idx > 0 {
			if rest[idx:] == "/alias" {
				return "local"
			}
			cand := rest[:idx]
			switch cand {
			case "local", "enroll", "join-tokens", "role", "batch-upgrade":
				return "local"
			default:
				return cand
			}
		}
	}
	return "local"
}

func sameOriginHost(originURL, reqHost string) bool {
	idx := strings.Index(originURL, "://")
	if idx < 0 {
		return false
	}
	rest := originURL[idx+3:]
	if slash := strings.IndexByte(rest, '/'); slash >= 0 {
		rest = rest[:slash]
	}
	return strings.EqualFold(rest, reqHost)
}
