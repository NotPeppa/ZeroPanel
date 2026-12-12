package node

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"crypto/tls"
	"crypto/x509"
	"encoding/base64"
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
	"sync/atomic"
	"time"

	"github.com/coder/websocket"
	"github.com/hashicorp/yamux"

	"github.com/NotPeppa/ZeroPanel/internal/config"
	"github.com/NotPeppa/ZeroPanel/internal/ipc"
	"github.com/NotPeppa/ZeroPanel/internal/version"
)

const MasterChallengePath = "/_tunnel/challenge"

type MasterChallengeResponse struct {
	Fingerprint string `json:"fingerprint"`
	Signature   string `json:"signature"`
}

type AuthorizeTunnelRequest struct {
	NodeID               string `json:"node_id"`
	CertB64              string `json:"cert_b64"`
	Proof                string `json:"proof"`
	RemoteAddr           string `json:"remote_addr"`
	AgentVersion         string `json:"agent_version"`
	ProtoVersion         int    `json:"proto_version"`
	ChallengeFingerprint string `json:"challenge_fingerprint,omitempty"`
}

type AuthorizeTunnelResponse struct {
	Authorized      bool   `json:"authorized"`
	MasterProof     string `json:"master_proof,omitempty"`
	MasterCertProof string `json:"master_cert_proof,omitempty"`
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
	CPUCores      int                 `json:"cpu_cores,omitempty"`
	CPUPercent    float64             `json:"cpu_percent"`
	MemTotal      uint64              `json:"mem_total,omitempty"`
	MemUsed       uint64              `json:"mem_used,omitempty"`
	MemPercent    float64             `json:"mem_percent"`
	DiskTotal     uint64              `json:"disk_total,omitempty"`
	DiskUsed      uint64              `json:"disk_used,omitempty"`
	DiskPercent   float64             `json:"disk_percent"`
	Load1         float64             `json:"load1"`
	NetRxBps      uint64              `json:"net_rx_bps"`
	NetTxBps      uint64              `json:"net_tx_bps"`
	UptimeSec     uint64              `json:"uptime_sec,omitempty"`
	ExpiringCerts []ExpiringCertBrief `json:"expiring_certs,omitempty"`
}

type HeartbeatTunnelRequest struct {
	NodeID        string                  `json:"node_id"`
	Online        bool                    `json:"online"`
	RemoteAddr    string                  `json:"remote_addr"`
	AgentVersion  string                  `json:"agent_version"`
	Telemetry     *AgentTelemetrySnapshot `json:"telemetry,omitempty"`
	SkipAlertEval bool                    `json:"skip_alert_eval,omitempty"`
}

type HeartbeatTunnelResponse struct {
	Revoked bool `json:"revoked"`
}

type activeTunnel struct {
	nodeID       string
	remoteAddr   string
	version      string
	connectedAt  time.Time
	session      *yamux.Session
	proxy        *httputil.ReverseProxy
	agentHTTP    *http.Client
	sampleMu     sync.Mutex
	lastSampleAt time.Time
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

// HandleMasterChallenge forwards separately scoped agent proof to Core for signing.
func (h *TunnelHub) HandleMasterChallenge(w http.ResponseWriter, r *http.Request, fingerprint string) {
	if r.Method != http.MethodPost || r.TLS == nil || fingerprint == "" ||
		r.Header.Get(HeaderTunnelNodeID) == "" || r.Header.Get(HeaderTunnelCertB64) == "" ||
		r.Header.Get(HeaderTunnelProof) == "" {
		w.WriteHeader(http.StatusNotFound)
		return
	}
	body, _ := json.Marshal(AuthorizeTunnelRequest{
		NodeID: r.Header.Get(HeaderTunnelNodeID), CertB64: r.Header.Get(HeaderTunnelCertB64),
		Proof: r.Header.Get(HeaderTunnelProof), ChallengeFingerprint: fingerprint,
	})
	req, err := http.NewRequestWithContext(r.Context(), http.MethodPost, "http://core/_internal/nodes/challenge", bytes.NewReader(body))
	if err != nil {
		w.WriteHeader(http.StatusNotFound)
		return
	}
	req.Header.Set(ipc.HeaderPeerRole, "gateway")
	req.Header.Set("Content-Type", "application/json")
	resp, err := h.coreHTTP.Do(req)
	if err != nil {
		w.WriteHeader(http.StatusNotFound)
		return
	}
	defer resp.Body.Close()
	var result MasterChallengeResponse
	if resp.StatusCode != http.StatusOK || json.NewDecoder(io.LimitReader(resp.Body, 4096)).Decode(&result) != nil {
		w.WriteHeader(http.StatusNotFound)
		return
	}
	w.Header().Set("Cache-Control", "no-store")
	w.Header().Set("Content-Type", "application/json")
	_ = json.NewEncoder(w).Encode(result)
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
	var authRes AuthorizeTunnelResponse
	_ = json.NewDecoder(io.LimitReader(resp.Body, 8192)).Decode(&authRes)
	_ = resp.Body.Close()

	if authRes.MasterProof != "" {
		w.Header().Set(HeaderTunnelMasterProof, authRes.MasterProof)
	}
	if authRes.MasterCertProof != "" {
		w.Header().Set(HeaderTunnelMasterCertProof, authRes.MasterCertProof)
	}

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
			// Defense-in-depth: never forward Master admin credentials to managed Agents.
			req.Header.Del("Cookie")
			req.Header.Del("Authorization")
			req.Header.Del("X-CSRF-Token")
			req.Header.Del(ipc.HeaderInternalMCPToken)
			req.Header.Del("X-ZP-Entry")
			req.Header.Del("X-ZP-Proto")
		},
		ModifyResponse: func(resp *http.Response) error {
			// Prevent a compromised Agent from planting cookies or serving active HTML/SVG on Master's origin.
			resp.Header.Del("Set-Cookie")
			resp.Header.Del("Set-Cookie2")
			resp.Header.Set("X-Content-Type-Options", "nosniff")
			resp.Header.Set("X-Frame-Options", "DENY")
			if resp.StatusCode != http.StatusSwitchingProtocols {
				ct := strings.ToLower(strings.TrimSpace(resp.Header.Get("Content-Type")))
				isSafeAPI := strings.HasPrefix(ct, "application/json") ||
					strings.HasPrefix(ct, "text/event-stream") ||
					strings.HasPrefix(ct, "text/plain") ||
					strings.HasPrefix(ct, "application/octet-stream")
				if !isSafeAPI {
					resp.Header.Set("Content-Security-Policy", "sandbox")
					cd := strings.ToLower(strings.TrimSpace(resp.Header.Get("Content-Disposition")))
					if !strings.HasPrefix(cd, "attachment") {
						resp.Header.Set("Content-Disposition", "attachment")
					}
				}
			}
			return nil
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

	agentHTTP := &http.Client{
		Transport: trans,
		Timeout:   4 * time.Second,
	}

	entry := &activeTunnel{
		nodeID:      nodeID,
		remoteAddr:  remoteIP,
		version:     agentVer,
		connectedAt: time.Now(),
		session:     ymSrv,
		proxy:       rp,
		agentHTTP:   agentHTTP,
	}

	// Replace stale session if Agent reconnected
	h.mu.Lock()
	if prev, exists := h.sessions[nodeID]; exists {
		_ = prev.session.Close()
	}
	h.sessions[nodeID] = entry
	h.mu.Unlock()

	h.logger.Info("agent tunnel connected", "node", nodeID, "ip", remoteIP, "version", agentVer)
	initTel := fetchAgentTelemetry(tunCtx, agentHTTP)
	if initTel != nil && initTel.Sampled {
		entry.sampleMu.Lock()
		entry.lastSampleAt = time.Now()
		entry.sampleMu.Unlock()
	}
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
				if tel != nil && tel.Sampled {
					entry.sampleMu.Lock()
					entry.lastSampleAt = time.Now()
					entry.sampleMu.Unlock()
				}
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

// RefreshOnlineTelemetry samples telemetry concurrently from online Agent tunnels whose last sample is older
// than minInterval, pushing a non-alerting snapshot update to Core for real-time Overview rendering.
func (h *TunnelHub) RefreshOnlineTelemetry(parentCtx context.Context, minInterval time.Duration) {
	h.mu.RLock()
	if len(h.sessions) == 0 {
		h.mu.RUnlock()
		return
	}
	targets := make([]*activeTunnel, 0, len(h.sessions))
	for _, tun := range h.sessions {
		if tun != nil && tun.agentHTTP != nil && !tun.session.IsClosed() {
			targets = append(targets, tun)
		}
	}
	h.mu.RUnlock()

	if len(targets) == 0 {
		return
	}

	ctx, cancel := context.WithTimeout(parentCtx, 1500*time.Millisecond)
	defer cancel()

	var wg sync.WaitGroup
	for _, tun := range targets {
		wg.Add(1)
		go func(t *activeTunnel) {
			defer wg.Done()
			t.sampleMu.Lock()
			if minInterval > 0 && !t.lastSampleAt.IsZero() && time.Since(t.lastSampleAt) < minInterval {
				t.sampleMu.Unlock()
				return
			}
			tel := fetchAgentTelemetry(ctx, t.agentHTTP)
			if tel != nil && tel.Sampled {
				t.lastSampleAt = time.Now()
			}
			t.sampleMu.Unlock()

			if tel != nil && tel.Sampled {
				h.sendHeartbeatWithOpts(t.nodeID, true, t.remoteAddr, t.version, tel, true)
			}
		}(tun)
	}
	wg.Wait()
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
	return h.sendHeartbeatWithOpts(nodeID, online, remoteIP, agentVer, tel, false)
}

func (h *TunnelHub) sendHeartbeatWithOpts(nodeID string, online bool, remoteIP, agentVer string, tel *AgentTelemetrySnapshot, skipAlertEval bool) (revoked bool) {
	body, _ := json.Marshal(HeartbeatTunnelRequest{
		NodeID:        nodeID,
		Online:        online,
		RemoteAddr:    remoteIP,
		AgentVersion:  agentVer,
		Telemetry:     tel,
		SkipAlertEval: skipAlertEval,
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

	agentHandler := withWebsiteProbes(coreProxy)
	var clockOffsetSec atomic.Int64
	backoff := 500 * time.Millisecond
	for {
		if ctx.Err() != nil {
			return nil
		}
		started := time.Now()
		err := connectAndServeAgentOnce(ctx, cfg, agentHandler, logger, &clockOffsetSec, time.Now)
		if ctx.Err() != nil {
			return nil
		}
		if errors.Is(err, errClockOffsetCalibrated) {
			backoff = 500 * time.Millisecond
			select {
			case <-ctx.Done():
				return nil
			case <-time.After(50 * time.Millisecond):
			}
			continue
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

var errClockOffsetCalibrated = errors.New("calibrated master clock offset")

func connectAndServeAgentOnce(
	ctx context.Context,
	cfg *config.Config,
	coreProxy http.Handler,
	logger *slog.Logger,
	clockOffsetSec *atomic.Int64,
	nowFn func() time.Time,
) error {
	if nowFn == nil {
		nowFn = time.Now
	}
	certPEM, err := os.ReadFile(cfg.AgentCertPath())
	if err != nil {
		return fmt.Errorf("read agent.crt: %w", err)
	}
	keyPEM, err := os.ReadFile(cfg.AgentKeyPath())
	if err != nil {
		return fmt.Errorf("read agent.key: %w", err)
	}

	masterPub := LoadSavedMasterIdentityPub(cfg)
	wsURL := toWebSocketTunnelURL(cfg.Node.MasterURL)
	isWSS := strings.HasPrefix(strings.ToLower(wsURL), "wss://")

	nowFunc := func() time.Time {
		var off int64
		if clockOffsetSec != nil {
			off = clockOffsetSec.Load()
		}
		return nowFn().Add(time.Duration(off) * time.Second)
	}
	tlsCfg := &tls.Config{MinVersion: tls.VersionTLS12, Time: nowFunc}
	if isWSS {
		// Legacy master_insecure_tls never relaxes TLS verification for a tunnel.
		if fp := strings.TrimSpace(cfg.Node.MasterCertFingerprint); fp != "" {
			pinnedFP, err := NormalizeCertFingerprint(fp)
			if err != nil {
				return fmt.Errorf("invalid master_cert_fingerprint in config: %w", err)
			}
			tlsCfg.InsecureSkipVerify = true
			tlsCfg.VerifyPeerCertificate = VerifyPinnedCertFingerprint(pinnedFP)
		} else {
			tlsCfg.RootCAs, _ = x509.SystemCertPool()
			if tlsCfg.RootCAs == nil {
				tlsCfg.RootCAs = x509.NewCertPool()
			}
			if caPEM, err := os.ReadFile(cfg.MasterCACertPath()); err == nil {
				tlsCfg.RootCAs.AppendCertsFromPEM(caPEM)
			}
		}

		if len(masterPub) == ed25519.PublicKeySize {
			fp, err := authenticateMasterCertificate(ctx, wsURL, cfg.Node.ID, certPEM, keyPEM, masterPub, nowFunc())
			if err != nil {
				return err
			}
			if fp != "" {
				tlsCfg.InsecureSkipVerify = true
				tlsCfg.VerifyPeerCertificate = VerifyPinnedCertFingerprint(fp)
			}
		}
	}

	hdrMap, err := BuildTunnelHandshakeHeadersAt(cfg.Node.ID, version.Short(), certPEM, keyPEM, nowFunc())
	if err != nil {
		return err
	}
	// The challenge never offers a client TLS certificate, and the tunnel only
	// sends the HTTP proof once the pinned leaf or the host's CA chain has verified.
	httpHdr := make(http.Header, len(hdrMap))
	for k, v := range hdrMap {
		httpHdr.Set(k, v)
	}
	if tlsCert, err := tls.X509KeyPair(certPEM, keyPEM); err == nil {
		tlsCfg.Certificates = []tls.Certificate{tlsCert}
	}
	tunnelTransport := &http.Transport{TLSClientConfig: tlsCfg}
	defer tunnelTransport.CloseIdleConnections()

	dialStarted := nowFn()
	dialCtx, cancelDial := context.WithTimeout(ctx, 15*time.Second)
	wsConn, resp, err := websocket.Dial(dialCtx, wsURL, &websocket.DialOptions{
		HTTPHeader: httpHdr,
		HTTPClient: &http.Client{
			Transport:     tunnelTransport,
			CheckRedirect: rejectTunnelRedirect,
		},
	})
	cancelDial()
	if err != nil {
		if resp != nil {
			if resp.Body != nil {
				_ = resp.Body.Close()
			}
			if clockOffsetSec != nil {
				if nextSec, ok := parseServerClockOffsetSec(resp.Header.Get("Date"), dialStarted, nowFn()); ok {
					prevSec := clockOffsetSec.Swap(nextSec)
					diff := nextSec - prevSec
					if diff < 0 {
						diff = -diff
					}
					if diff >= 15 {
						logger.Info("calibrated agent tunnel clock offset from master Date header", "offset_sec", nextSec)
						return fmt.Errorf("%w: %v", errClockOffsetCalibrated, err)
					}
				}
			}
		}
		return err
	}

	if resp != nil && len(masterPub) == ed25519.PublicKeySize {
		if masterProof := strings.TrimSpace(resp.Header.Get(HeaderTunnelMasterProof)); masterProof != "" {
			if err := VerifyMasterTunnelProof(masterPub, cfg.Node.ID, hdrMap[HeaderTunnelProof], "", masterProof); err != nil {
				_ = wsConn.CloseNow()
				return fmt.Errorf("rejected untrusted master tunnel handshake: %w", err)
			}
		}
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

func rejectTunnelRedirect(*http.Request, []*http.Request) error {
	return http.ErrUseLastResponse
}

// authenticateMasterCertificate only sends a proof scoped to the challenge. An
// empty fingerprint permits compatibility via the tunnel's strict TLS verifier.
func authenticateMasterCertificate(ctx context.Context, wsURL, nodeID string, certPEM, keyPEM []byte, masterPub ed25519.PublicKey, now time.Time) (string, error) {
	headers, err := buildAgentProofHeaders(nodeID, "", certPEM, keyPEM, now, masterChallengePurpose)
	if err != nil {
		return "", err
	}
	challengeURL := "https://" + strings.TrimSuffix(strings.TrimPrefix(wsURL, "wss://"), "/_tunnel/ws") + MasterChallengePath
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, challengeURL, nil)
	if err != nil {
		return "", err
	}
	for key, value := range headers {
		req.Header.Set(key, value)
	}
	// The Ed25519 response binds this unauthenticated TLS leaf to the enrolled
	// master. The subsequent tunnel handshake independently verifies that leaf.
	transport := &http.Transport{TLSClientConfig: &tls.Config{
		MinVersion: tls.VersionTLS12, InsecureSkipVerify: true,
	}}
	defer transport.CloseIdleConnections()
	client := &http.Client{Transport: transport, Timeout: 10 * time.Second, CheckRedirect: rejectTunnelRedirect}
	resp, err := client.Do(req)
	if err != nil {
		// A failed probe supplies no pin. The tunnel must independently
		// authenticate via its configured pin or CA before sending credentials.
		return "", ctx.Err()
	}
	defer resp.Body.Close()
	// Older gateways and proxies may deny POST or return an HTML page.
	if resp.StatusCode != http.StatusOK || !strings.HasPrefix(resp.Header.Get("Content-Type"), "application/json") {
		return "", nil
	}
	if resp.TLS == nil || len(resp.TLS.PeerCertificates) == 0 {
		return "", errors.New("master certificate challenge did not use TLS")
	}
	var result MasterChallengeResponse
	if err := json.NewDecoder(io.LimitReader(resp.Body, 4096)).Decode(&result); err != nil {
		return "", fmt.Errorf("decode master certificate challenge: %w", err)
	}
	fingerprint, err := NormalizeCertFingerprint(result.Fingerprint)
	if err != nil || fingerprint != result.Fingerprint {
		return "", errors.New("invalid master certificate challenge fingerprint")
	}
	signature, err := base64.RawURLEncoding.DecodeString(result.Signature)
	if err != nil || !ed25519.Verify(masterPub, MasterChallengeMessage(nodeID, headers[HeaderTunnelProof], fingerprint), signature) {
		return "", errors.New("invalid master certificate challenge signature")
	}
	if fingerprint != CertDERFingerprintHex(resp.TLS.PeerCertificates[0].Raw) {
		// A TLS-terminating proxy may use a separate leaf. A signed leaf
		// mismatch can only fall back to the configured strict verifier.
		return "", nil
	}
	return fingerprint, nil
}

func toWebSocketTunnelURL(masterURL string) string {
	u := strings.TrimRight(strings.TrimSpace(masterURL), "/")
	switch {
	case strings.HasPrefix(strings.ToLower(u), "https://"):
		u = "wss://" + u[len("https://"):]
	case strings.HasPrefix(strings.ToLower(u), "http://"):
		u = "ws://" + u[len("http://"):]
	}
	return u + "/_tunnel/ws"
}

// parseServerClockOffsetSec calculates `(serverDate - localMidpoint)` in whole seconds from an HTTP `Date` header.
func parseServerClockOffsetSec(dateHdr string, dialStart, dialEnd time.Time) (int64, bool) {
	dateHdr = strings.TrimSpace(dateHdr)
	if dateHdr == "" {
		return 0, false
	}
	srvTime, err := http.ParseTime(dateHdr)
	if err != nil || srvTime.IsZero() {
		return 0, false
	}
	rtt := dialEnd.Sub(dialStart)
	if rtt < 0 {
		rtt = 0
	}
	mid := dialStart.Add(rtt / 2)
	delta := srvTime.Sub(mid)
	if delta >= 0 {
		return int64((delta + 500*time.Millisecond) / time.Second), true
	}
	return int64((delta - 500*time.Millisecond) / time.Second), true
}
