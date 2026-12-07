package node

import (
	"bytes"
	"context"
	"crypto/tls"
	"crypto/x509"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"net"
	"net/http"
	"net/http/httputil"
	"os"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/coder/websocket"
	"github.com/hashicorp/yamux"

	"github.com/NotPeppa/ZeroPanel/internal/config"
	"github.com/NotPeppa/ZeroPanel/internal/ipc"
	"github.com/NotPeppa/ZeroPanel/internal/version"
)

type AuthorizeTunnelRequest struct {
	NodeID       string `json:"node_id"`
	CertB64      string `json:"cert_b64"`
	Proof        string `json:"proof"`
	RemoteAddr   string `json:"remote_addr"`
	AgentVersion string `json:"agent_version"`
	ProtoVersion int    `json:"proto_version"`
}

type ExpiringCertBrief struct {
	ID       int64     `json:"id"`
	Name     string    `json:"name"`
	Domains  []string  `json:"domains"`
	NotAfter time.Time `json:"not_after"`
}

type AgentTelemetrySnapshot struct {
	Sampled       bool                `json:"sampled"`
	Hostname      string              `json:"hostname"`
	CPUPercent    float64             `json:"cpu_percent"`
	MemPercent    float64             `json:"mem_percent"`
	DiskPercent   float64             `json:"disk_percent"`
	Load1         float64             `json:"load1"`
	ExpiringCerts []ExpiringCertBrief `json:"expiring_certs,omitempty"`
}

type HeartbeatTunnelRequest struct {
	NodeID       string                  `json:"node_id"`
	Online       bool                    `json:"online"`
	RemoteAddr   string                  `json:"remote_addr"`
	AgentVersion string                  `json:"agent_version"`
	Telemetry    *AgentTelemetrySnapshot `json:"telemetry,omitempty"`
}

type HeartbeatTunnelResponse struct {
	Revoked bool `json:"revoked"`
}

type activeTunnel struct {
	nodeID      string
	remoteAddr  string
	version     string
	connectedAt time.Time
	session     *yamux.Session
	proxy       *httputil.ReverseProxy
}

// TunnelHub runs inside Master Gateway, accepting mTLS/cert-authenticated WebSocket+yamux Agent connections (§15.2 & §15.3).
type TunnelHub struct {
	coreHTTP *http.Client
	logger   *slog.Logger

	mu       sync.RWMutex
	sessions map[string]*activeTunnel
}

func NewTunnelHub(coreHTTP *http.Client, logger *slog.Logger) *TunnelHub {
	if logger == nil {
		logger = slog.New(slog.NewTextHandler(io.Discard, nil))
	}
	return &TunnelHub{
		coreHTTP: coreHTTP,
		logger:   logger,
		sessions: make(map[string]*activeTunnel),
	}
}

func (h *TunnelHub) IsOnline(nodeID string) bool {
	h.mu.RLock()
	tun, ok := h.sessions[nodeID]
	h.mu.RUnlock()
	return ok && tun != nil && !tun.session.IsClosed()
}

func (h *TunnelHub) Disconnect(nodeID string) {
	h.mu.Lock()
	tun, ok := h.sessions[nodeID]
	if ok {
		delete(h.sessions, nodeID)
	}
	h.mu.Unlock()
	if ok && tun != nil {
		_ = tun.session.Close()
	}
}

// HandleIncomingWS authenticates an Agent tunnel via Core `/_internal/nodes/authorize`, upgrades to WebSocket, and starts yamux.Server.
func (h *TunnelHub) HandleIncomingWS(w http.ResponseWriter, r *http.Request, remoteIP string) {
	h.HandleIncomingWSWithMode(w, r, remoteIP, false)
}

// HandleIncomingWSWithMode authenticates an Agent tunnel; when stealth404 is true (root `/_tunnel/ws` without admin entry),
// any unauthorized probe receives a bare empty 404 with zero headers/body to prevent panel fingerprinting.
func (h *TunnelHub) HandleIncomingWSWithMode(w http.ResponseWriter, r *http.Request, remoteIP string, stealth404 bool) {
	nodeID := strings.TrimSpace(r.Header.Get(HeaderTunnelNodeID))
	certB64 := strings.TrimSpace(r.Header.Get(HeaderTunnelCertB64))
	proof := strings.TrimSpace(r.Header.Get(HeaderTunnelProof))
	agentVer := strings.TrimSpace(r.Header.Get(HeaderTunnelAgentVer))
	protoVer, _ := strconv.Atoi(strings.TrimSpace(r.Header.Get(HeaderTunnelProtoVer)))

	authBody, _ := json.Marshal(AuthorizeTunnelRequest{
		NodeID:       nodeID,
		CertB64:      certB64,
		Proof:        proof,
		RemoteAddr:   remoteIP,
		AgentVersion: agentVer,
		ProtoVersion: protoVer,
	})
	authReq, err := http.NewRequestWithContext(r.Context(), http.MethodPost, "http://core/_internal/nodes/authorize", bytes.NewReader(authBody))
	if err != nil {
		if stealth404 {
			w.WriteHeader(http.StatusNotFound)
			return
		}
		http.Error(w, "internal error", http.StatusInternalServerError)
		return
	}
	authReq.Header.Set("Content-Type", "application/json")
	authReq.Header.Set(ipc.HeaderPeerRole, "gateway")

	resp, err := h.coreHTTP.Do(authReq)
	if err != nil {
		if stealth404 {
			w.WriteHeader(http.StatusNotFound)
			return
		}
		http.Error(w, "core unavailable", http.StatusBadGateway)
		return
	}
	if resp.StatusCode != http.StatusOK {
		if stealth404 {
			_ = resp.Body.Close()
			w.WriteHeader(http.StatusNotFound)
			return
		}
		msg, _ := io.ReadAll(io.LimitReader(resp.Body, 4096))
		_ = resp.Body.Close()
		http.Error(w, string(msg), resp.StatusCode)
		return
	}
	_ = resp.Body.Close()

	wsConn, err := websocket.Accept(w, r, &websocket.AcceptOptions{
		InsecureSkipVerify: true, // Authenticated via CA client certificate + proof-of-possession
	})
	if err != nil {
		return
	}
	wsConn.SetReadLimit(64 * 1024 * 1024)

	tunCtx, cancel := context.WithCancel(context.Background())
	defer cancel()

	netConn := websocket.NetConn(tunCtx, wsConn, websocket.MessageBinary)
	ymCfg := yamux.DefaultConfig()
	ymCfg.EnableKeepAlive = true
	ymCfg.KeepAliveInterval = 20 * time.Second
	ymCfg.LogOutput = io.Discard

	ymSrv, err := yamux.Server(netConn, ymCfg)
	if err != nil {
		_ = netConn.Close()
		return
	}

	trans := &http.Transport{
		DialContext: func(ctx context.Context, _, _ string) (net.Conn, error) {
			return ymSrv.Open()
		},
		DisableCompression:    true,
		MaxIdleConns:          32,
		IdleConnTimeout:       60 * time.Second,
		ResponseHeaderTimeout: 60 * time.Second,
	}
	rp := &httputil.ReverseProxy{
		Director: func(req *http.Request) {
			req.URL.Scheme = "http"
			req.URL.Host = "agent-tunnel"
		},
		Transport: trans,
		ErrorHandler: func(rw http.ResponseWriter, req *http.Request, pErr error) {
			rw.Header().Set("Content-Type", "application/json; charset=utf-8")
			rw.WriteHeader(http.StatusBadGateway)
			_ = json.NewEncoder(rw).Encode(map[string]any{
				"error": map[string]any{
					"code":    "TUNNEL_STREAM_ERROR",
					"message": fmt.Sprintf("转发请求至节点 %s 失败: %v", nodeID, pErr),
					"detail":  map[string]any{},
				},
			})
		},
	}

	entry := &activeTunnel{
		nodeID:      nodeID,
		remoteAddr:  remoteIP,
		version:     agentVer,
		connectedAt: time.Now(),
		session:     ymSrv,
		proxy:       rp,
	}

	// Replace stale session if Agent reconnected
	h.mu.Lock()
	if prev, exists := h.sessions[nodeID]; exists {
		_ = prev.session.Close()
	}
	h.sessions[nodeID] = entry
	h.mu.Unlock()

	agentHTTP := &http.Client{
		Transport: trans,
		Timeout:   4 * time.Second,
	}

	h.logger.Info("agent tunnel connected", "node", nodeID, "ip", remoteIP, "version", agentVer)
	initTel := fetchAgentTelemetry(tunCtx, agentHTTP)
	h.sendHeartbeat(nodeID, true, remoteIP, agentVer, initTel)

	defer func() {
		_ = ymSrv.Close()
		trans.CloseIdleConnections()
		h.mu.Lock()
		if cur, ok := h.sessions[nodeID]; ok && cur == entry {
			delete(h.sessions, nodeID)
		}
		h.mu.Unlock()
		h.sendHeartbeat(nodeID, false, remoteIP, agentVer, nil)
		h.logger.Info("agent tunnel disconnected", "node", nodeID)
	}()

	// Block until yamux session closes or Core marks node revoked; sample Agent telemetry once per minute (every 6th 10s tick)
	ticker := time.NewTicker(10 * time.Second)
	defer ticker.Stop()
	closeCh := ymSrv.CloseChan()
	tickCount := 0
	for {
		select {
		case <-closeCh:
			return
		case <-ticker.C:
			tickCount++
			var tel *AgentTelemetrySnapshot
			if tickCount%6 == 0 {
				tel = fetchAgentTelemetry(tunCtx, agentHTTP)
			}
			if revoked := h.sendHeartbeat(nodeID, true, remoteIP, agentVer, tel); revoked {
				h.logger.Warn("closing revoked agent tunnel", "node", nodeID)
				return
			}
		}
	}
}

// ProxyToNode forwards an already-authenticated HTTP or WebSocket request over yamux to the target Agent (§15.3 Step 3).
func (h *TunnelHub) ProxyToNode(nodeID string, w http.ResponseWriter, outReq *http.Request) {
	h.mu.RLock()
	tun, ok := h.sessions[nodeID]
	h.mu.RUnlock()

	if !ok || tun == nil || tun.session.IsClosed() {
		w.Header().Set("Content-Type", "application/json; charset=utf-8")
		w.WriteHeader(http.StatusBadGateway)
		_ = json.NewEncoder(w).Encode(map[string]any{
			"error": map[string]any{
				"code":    "NODE_OFFLINE",
				"message": fmt.Sprintf("远程节点 %s 当前不在线或隧道已断开", nodeID),
				"detail":  map[string]any{},
			},
		})
		return
	}
	tun.proxy.ServeHTTP(w, outReq)
}

func fetchAgentTelemetry(parentCtx context.Context, agentHTTP *http.Client) *AgentTelemetrySnapshot {
	ctx, cancel := context.WithTimeout(parentCtx, 3*time.Second)
	defer cancel()
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, "http://agent-tunnel/_internal/agent/telemetry", nil)
	if err != nil {
		return nil
	}
	resp, err := agentHTTP.Do(req)
	if err != nil {
		return nil
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		return nil
	}
	var snap AgentTelemetrySnapshot
	if err := json.NewDecoder(io.LimitReader(resp.Body, 64*1024)).Decode(&snap); err != nil {
		return nil
	}
	return &snap
}

func (h *TunnelHub) sendHeartbeat(nodeID string, online bool, remoteIP, agentVer string, tel *AgentTelemetrySnapshot) (revoked bool) {
	body, _ := json.Marshal(HeartbeatTunnelRequest{
		NodeID:       nodeID,
		Online:       online,
		RemoteAddr:   remoteIP,
		AgentVersion: agentVer,
		Telemetry:    tel,
	})
	ctx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
	defer cancel()
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, "http://core/_internal/nodes/heartbeat", bytes.NewReader(body))
	if err != nil {
		return false
	}
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set(ipc.HeaderPeerRole, "gateway")
	resp, err := h.coreHTTP.Do(req)
	if err != nil {
		return false
	}
	defer resp.Body.Close()
	var hbRes HeartbeatTunnelResponse
	_ = json.NewDecoder(resp.Body).Decode(&hbRes)
	return hbRes.Revoked
}

// RunAgentTunnelLoop runs inside Agent's unprivileged `zp _gateway` process, maintaining an outbound
// WebSocket + yamux connection to Master with exponential backoff and forwarding streams to local `core.sock` (§15.2 & §15.3).
func RunAgentTunnelLoop(ctx context.Context, cfg *config.Config, logger *slog.Logger) error {
	if logger == nil {
		logger = slog.New(slog.NewTextHandler(io.Discard, nil))
	}
	if cfg.Node.ID == "" || cfg.Node.MasterURL == "" {
		return errors.New("agent role requires node.id and node.master_url in config.toml")
	}

	sockPath := cfg.CoreSocketPath()
	coreTrans := &http.Transport{
		DialContext: func(dCtx context.Context, _, _ string) (net.Conn, error) {
			var d net.Dialer
			return d.DialContext(dCtx, "unix", sockPath)
		},
		DisableCompression:    true,
		MaxIdleConns:          32,
		IdleConnTimeout:       60 * time.Second,
		ResponseHeaderTimeout: 60 * time.Second,
	}
	defer coreTrans.CloseIdleConnections()

	nodePrefix := "/api/v1/nodes/" + cfg.Node.ID + "/"
	coreProxy := &httputil.ReverseProxy{
		Director: func(req *http.Request) {
			req.URL.Scheme = "http"
			req.URL.Host = "agent-core"
			// §15.3 Step 4: Rewrite `/api/v1/nodes/<id>/...` -> `/api/v1/nodes/local/...`
			if strings.HasPrefix(req.URL.Path, nodePrefix) {
				req.URL.Path = "/api/v1/nodes/local/" + strings.TrimPrefix(req.URL.Path, nodePrefix)
			}
			req.RequestURI = ""
			req.Header.Set(ipc.HeaderPeerRole, "gateway")
		},
		Transport: coreTrans,
	}

	backoff := 500 * time.Millisecond
	for {
		if ctx.Err() != nil {
			return nil
		}
		started := time.Now()
		err := connectAndServeAgentOnce(ctx, cfg, coreProxy, logger)
		if ctx.Err() != nil {
			return nil
		}
		logger.Warn("agent tunnel disconnected; scheduling reconnect", "err", err, "backoff", backoff)
		if time.Since(started) > 20*time.Second {
			backoff = 500 * time.Millisecond
		} else if backoff < 15*time.Second {
			backoff *= 2
		}
		select {
		case <-ctx.Done():
			return nil
		case <-time.After(backoff):
		}
	}
}

func connectAndServeAgentOnce(ctx context.Context, cfg *config.Config, coreProxy http.Handler, logger *slog.Logger) error {
	certPEM, err := os.ReadFile(cfg.AgentCertPath())
	if err != nil {
		return fmt.Errorf("read agent.crt: %w", err)
	}
	keyPEM, err := os.ReadFile(cfg.AgentKeyPath())
	if err != nil {
		return fmt.Errorf("read agent.key: %w", err)
	}
	hdrMap, err := BuildTunnelHandshakeHeaders(cfg.Node.ID, version.Short(), certPEM, keyPEM)
	if err != nil {
		return err
	}

	tlsCfg := &tls.Config{
		MinVersion:         tls.VersionTLS12,
		InsecureSkipVerify: cfg.Node.MasterInsecureTLS,
	}
	if tlsCert, err := tls.X509KeyPair(certPEM, keyPEM); err == nil {
		tlsCfg.Certificates = []tls.Certificate{tlsCert}
	}
	if !cfg.Node.MasterInsecureTLS {
		if caPEM, err := os.ReadFile(cfg.MasterCACertPath()); err == nil {
			pool, _ := x509.SystemCertPool()
			if pool == nil {
				pool = x509.NewCertPool()
			}
			pool.AppendCertsFromPEM(caPEM)
			tlsCfg.RootCAs = pool
		}
	}

	wsURL := toWebSocketTunnelURL(cfg.Node.MasterURL)
	httpHdr := make(http.Header, len(hdrMap))
	for k, v := range hdrMap {
		httpHdr.Set(k, v)
	}

	dialCtx, cancelDial := context.WithTimeout(ctx, 15*time.Second)
	wsConn, _, err := websocket.Dial(dialCtx, wsURL, &websocket.DialOptions{
		HTTPHeader: httpHdr,
		HTTPClient: &http.Client{
			Transport: &http.Transport{TLSClientConfig: tlsCfg},
		},
	})
	cancelDial()
	if err != nil {
		return err
	}
	wsConn.SetReadLimit(64 * 1024 * 1024)

	sessCtx, cancelSess := context.WithCancel(ctx)
	defer cancelSess()

	netConn := websocket.NetConn(sessCtx, wsConn, websocket.MessageBinary)
	ymCfg := yamux.DefaultConfig()
	ymCfg.EnableKeepAlive = true
	ymCfg.KeepAliveInterval = 20 * time.Second
	ymCfg.LogOutput = io.Discard

	ymCli, err := yamux.Client(netConn, ymCfg)
	if err != nil {
		_ = netConn.Close()
		return err
	}
	defer ymCli.Close()

	logger.Info("connected to master via yamux reverse tunnel", "node", cfg.Node.ID, "master", cfg.Node.MasterURL)

	httpSrv := &http.Server{
		Handler:           coreProxy,
		ReadHeaderTimeout: 10 * time.Second,
	}
	go func() {
		<-ctx.Done()
		_ = ymCli.Close()
	}()
	return httpSrv.Serve(ymCli)
}

func toWebSocketTunnelURL(masterURL string) string {
	u := strings.TrimRight(strings.TrimSpace(masterURL), "/")
	if strings.HasPrefix(u, "https://") {
		u = "wss://" + strings.TrimPrefix(u, "https://")
	} else if strings.HasPrefix(u, "http://") {
		u = "ws://" + strings.TrimPrefix(u, "http://")
	}
	return u + "/_tunnel/ws"
}
