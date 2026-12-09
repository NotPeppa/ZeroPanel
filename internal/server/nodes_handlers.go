package server

import (
	"context"
	"encoding/base64"
	"encoding/json"
	"fmt"
	"net"
	"net/http"
	"os"
	"runtime"
	"strings"
	"sync"
	"time"

	"github.com/shirou/gopsutil/v4/cpu"
	"github.com/shirou/gopsutil/v4/disk"
	"github.com/shirou/gopsutil/v4/host"
	"github.com/shirou/gopsutil/v4/load"
	"github.com/shirou/gopsutil/v4/mem"
	gnet "github.com/shirou/gopsutil/v4/net"

	"github.com/NotPeppa/ZeroPanel/internal/config"
	"github.com/NotPeppa/ZeroPanel/internal/lifecycle"
	"github.com/NotPeppa/ZeroPanel/internal/node"
	"github.com/NotPeppa/ZeroPanel/internal/notify"
	"github.com/NotPeppa/ZeroPanel/internal/security"
	"github.com/NotPeppa/ZeroPanel/internal/store"
	"github.com/NotPeppa/ZeroPanel/internal/version"
)

const joinTokenTTL = 15 * time.Minute

type NodeView struct {
	ID               string                       `json:"id"`
	Name             string                       `json:"name"`
	Role             string                       `json:"role"`
	Online           bool                         `json:"online"`
	Hostname         string                       `json:"hostname"`
	OS               string                       `json:"os"`
	Arch             string                       `json:"arch"`
	Version          string                       `json:"version"`
	ProtocolVersion  int                          `json:"protocol_version"`
	Address          string                       `json:"address"`
	LastSeenAt       *time.Time                   `json:"last_seen_at,omitempty"`
	MetricsReady     bool                         `json:"metrics_ready"`
	CPUCores         int                          `json:"cpu_cores,omitempty"`
	CPUPercent       float64                      `json:"cpu_percent"`
	MemTotal         uint64                       `json:"mem_total,omitempty"`
	MemUsed          uint64                       `json:"mem_used,omitempty"`
	MemPercent       float64                      `json:"mem_percent"`
	DiskTotal        uint64                       `json:"disk_total,omitempty"`
	DiskUsed         uint64                       `json:"disk_used,omitempty"`
	DiskPercent      float64                      `json:"disk_percent"`
	Load1            float64                      `json:"load1"`
	NetRxBps         uint64                       `json:"net_rx_bps"`
	NetTxBps         uint64                       `json:"net_tx_bps"`
	UptimeSec        uint64                       `json:"uptime_sec,omitempty"`
	HasAlertOverride bool                         `json:"has_alert_override"`
	AlertOverride    *notify.NodeResourceOverride `json:"alert_override,omitempty"`
}

func (s *CoreServer) isNodeOnline(id string) bool {
	s.nodesMu.RLock()
	seen, ok := s.onlineNodes[id]
	s.nodesMu.RUnlock()
	return ok && time.Since(seen) < 45*time.Second
}

func (s *CoreServer) setNodeOnline(id string, online bool) {
	s.nodesMu.Lock()
	if online {
		s.onlineNodes[id] = time.Now()
	} else {
		delete(s.onlineNodes, id)
	}
	s.nodesMu.Unlock()
}

// EvaluateClusterNodesHealth checks all enrolled Agent nodes and emits offline/recovery notifications on transitions.
func (s *CoreServer) EvaluateClusterNodesHealth(ctx context.Context) {
	if s.notify == nil || s.opts.Store == nil {
		return
	}
	enrolled, err := s.opts.Store.ListNodes(ctx)
	if err != nil {
		return
	}
	for _, n := range enrolled {
		s.notify.ObserveNodeStatus(ctx, n, s.isNodeOnline(n.ID))
	}
}

// resolveLocalNodeAddress determines a real display IP for the `local` node in Cluster Nodes view:
// 1. If accessed via or configured with a public IP literal, uses that IP directly;
// 2. If accessed via or configured with a public domain that resolves to a non-Cloudflare global IP (e.g. NAT cloud VM with EIP), caches and uses that resolved public IP;
// 3. Otherwise falls back to the host's primary non-loopback network interface IP.
func (s *CoreServer) resolveLocalNodeAddress(r *http.Request, cfg config.Config) string {
	candidates := []string{strings.TrimSpace(cfg.Server.Domain)}
	if r != nil && strings.TrimSpace(r.Host) != "" {
		candidates = append(candidates, security.ExtractRemoteHost(r.Host))
	}

	for _, cand := range candidates {
		cand = strings.ToLower(strings.Trim(cand, "[] "))
		if cand == "" || cand == "localhost" {
			continue
		}
		if ip := net.ParseIP(cand); ip != nil {
			if !ip.IsLoopback() && ip.IsGlobalUnicast() && !ip.IsPrivate() {
				if ip4 := ip.To4(); ip4 != nil {
					return ip4.String()
				}
				return ip.String()
			}
			continue
		}
		if !strings.Contains(cand, ".") ||
			strings.HasSuffix(cand, ".local") ||
			strings.HasSuffix(cand, ".internal") ||
			strings.HasSuffix(cand, ".openstacklocal") {
			continue
		}

		s.localAddrMu.Lock()
		if s.localAddrHost == cand && time.Now().Before(s.localAddrExp) {
			cached := s.localAddrIP
			s.localAddrMu.Unlock()
			if cached != "" {
				return cached
			}
			continue
		}
		s.localAddrMu.Unlock()

		lookupCtx, cancel := context.WithTimeout(context.Background(), 1200*time.Millisecond)
		addrs, err := net.DefaultResolver.LookupIPAddr(lookupCtx, cand)
		cancel()

		resolvedPublic := ""
		if err == nil {
			var v6Fallback string
			for _, a := range addrs {
				ip := a.IP
				if ip == nil || ip.IsLoopback() || ip.IsPrivate() || !ip.IsGlobalUnicast() || security.IsCloudflareIP(ip) {
					continue
				}
				if ip4 := ip.To4(); ip4 != nil {
					resolvedPublic = ip4.String()
					break
				}
				if v6Fallback == "" {
					v6Fallback = ip.String()
				}
			}
			if resolvedPublic == "" {
				resolvedPublic = v6Fallback
			}
		}

		s.localAddrMu.Lock()
		s.localAddrHost = cand
		s.localAddrIP = resolvedPublic
		s.localAddrExp = time.Now().Add(10 * time.Minute)
		s.localAddrMu.Unlock()

		if resolvedPublic != "" {
			return resolvedPublic
		}
	}

	return config.DetectPrimaryIP()
}

// handleListNodes returns the local node + all enrolled Agent nodes and their online tunnel status (§15.4).
func (s *CoreServer) handleListNodes(w http.ResponseWriter, r *http.Request) {
	ctx := r.Context()
	cfgSnap := s.settings.CurrentConfig()
	host, _ := os.Hostname()
	info := s.opts.Platform.Info()
	osName := info.PrettyName
	if osName == "" {
		osName = info.Distro + " " + info.Version
	}

	now := time.Now().UTC()
	var pol notify.AlertPolicy
	if s.notify != nil {
		pol = s.notify.LoadPolicy(ctx)
	}
	localTel := sampleQuickNodeTelemetry(ctx, s.opts.Store)
	localDispName := host
	if alias, err := s.opts.Store.GetSetting(ctx, "local_node_alias"); err == nil && strings.TrimSpace(alias) != "" {
		localDispName = strings.TrimSpace(alias)
	}
	if localDispName == "" {
		localDispName = "本机节点 (Local)"
	}
	localView := NodeView{
		ID:              "local",
		Name:            localDispName,
		Role:            cfgSnap.Node.Role,
		Online:          true,
		Hostname:        host,
		OS:              osName,
		Arch:            info.Arch,
		Version:         version.Short(),
		ProtocolVersion: node.ProtocolVersion,
		Address:         s.resolveLocalNodeAddress(r, cfgSnap),
		LastSeenAt:      &now,
		MetricsReady:    localTel.Sampled,
		CPUCores:        localTel.CPUCores,
		CPUPercent:      localTel.CPUPercent,
		MemTotal:        localTel.MemTotal,
		MemUsed:         localTel.MemUsed,
		MemPercent:      localTel.MemPercent,
		DiskTotal:       localTel.DiskTotal,
		DiskUsed:        localTel.DiskUsed,
		DiskPercent:     localTel.DiskPercent,
		Load1:           localTel.Load1,
		NetRxBps:        localTel.NetRxBps,
		NetTxBps:        localTel.NetTxBps,
		UptimeSec:       localTel.UptimeSec,
	}
	if ov, ok := pol.NodeOverrides["local"]; ok {
		ovCopy := ov
		localView.HasAlertOverride = true
		localView.AlertOverride = &ovCopy
	}
	out := []NodeView{localView}

	enrolled, err := s.opts.Store.ListNodes(ctx)
	if err == nil {
		for _, n := range enrolled {
			online := s.isNodeOnline(n.ID)
			nv := NodeView{
				ID:              n.ID,
				Name:            n.Name,
				Role:            "agent",
				Online:          online,
				Hostname:        n.Hostname,
				OS:              n.OS,
				Arch:            n.Arch,
				Version:         n.Version,
				ProtocolVersion: n.ProtocolVersion,
				Address:         n.Address,
				LastSeenAt:      n.LastSeenAt,
			}
			if ov, ok := pol.NodeOverrides[n.ID]; ok {
				ovCopy := ov
				nv.HasAlertOverride = true
				nv.AlertOverride = &ovCopy
			}
			if online {
				s.nodesMu.RLock()
				tel, ok := s.nodeTelemetry[n.ID]
				s.nodesMu.RUnlock()
				if ok && tel.Sampled {
					nv.MetricsReady = true
					nv.CPUCores = tel.CPUCores
					nv.CPUPercent = tel.CPUPercent
					nv.MemTotal = tel.MemTotal
					nv.MemUsed = tel.MemUsed
					nv.MemPercent = tel.MemPercent
					nv.DiskTotal = tel.DiskTotal
					nv.DiskUsed = tel.DiskUsed
					nv.DiskPercent = tel.DiskPercent
					nv.Load1 = tel.Load1
					nv.NetRxBps = tel.NetRxBps
					nv.NetTxBps = tel.NetTxBps
					nv.UptimeSec = tel.UptimeSec
				}
			}
			out = append(out, nv)
		}
	}

	WriteJSON(w, http.StatusOK, map[string]any{
		"role":  cfgSnap.Node.Role,
		"items": out,
	})
}

// handleUpdateNodeRole upgrades standalone -> master and initializes the built-in Cluster CA (§15.1).
func (s *CoreServer) handleUpdateNodeRole(w http.ResponseWriter, r *http.Request) {
	claims, _ := ClaimsFromContext(r.Context())
	var req struct {
		Role string `json:"role"` // "master" | "standalone"
	}
	if err := json.NewDecoder(http.MaxBytesReader(w, r.Body, 4096)).Decode(&req); err != nil {
		WriteError(w, http.StatusBadRequest, "INVALID_JSON", "请求格式无效", nil)
		return
	}
	targetRole := strings.ToLower(strings.TrimSpace(req.Role))
	if targetRole != "master" && targetRole != "standalone" {
		WriteError(w, http.StatusBadRequest, "INVALID_ROLE", "仅支持切换为 master 或 standalone", nil)
		return
	}

	cfgSnap := s.settings.CurrentConfig()
	if targetRole == "master" {
		if _, _, _, err := node.EnsureClusterCA(cfgSnap.ClusterCACertPath(), cfgSnap.ClusterCAKeyPath()); err != nil {
			WriteError(w, http.StatusInternalServerError, "CA_INIT_FAILED", err.Error(), nil)
			return
		}
	}

	cfgSnap.Node.Role = targetRole
	if err := cfgSnap.Save(s.opts.ConfigPath); err != nil {
		WriteError(w, http.StatusInternalServerError, "SAVE_CONFIG_FAILED", err.Error(), nil)
		return
	}
	s.settings.ReplaceCurrentConfig(cfgSnap)
	if s.opts.ReloadGatewayFunc != nil {
		_ = s.opts.ReloadGatewayFunc(&cfgSnap)
	}

	_ = s.opts.Store.WriteAudit(r.Context(), claims.Username, claims.ClientIP, "node.update_role", targetRole, "success", "")
	WriteJSON(w, http.StatusOK, map[string]any{"role": targetRole})
}

// handleUpdateNodeAlias updates ONLY the panel display alias for `local` or any enrolled Agent node without touching OS hostname.
func (s *CoreServer) handleUpdateNodeAlias(w http.ResponseWriter, r *http.Request) {
	claims, _ := ClaimsFromContext(r.Context())
	id := strings.TrimSpace(r.PathValue("id"))
	if id == "" {
		WriteError(w, http.StatusBadRequest, "INVALID_NODE_ID", "无效节点 ID", nil)
		return
	}

	var req struct {
		Name string `json:"name"`
	}
	if err := json.NewDecoder(http.MaxBytesReader(w, r.Body, 4096)).Decode(&req); err != nil {
		WriteError(w, http.StatusBadRequest, "INVALID_JSON", "请求格式无效", nil)
		return
	}
	alias := strings.TrimSpace(req.Name)
	if len([]rune(alias)) > 64 {
		WriteError(w, http.StatusBadRequest, "ALIAS_TOO_LONG", "显示别名长度不能超过 64 个字符", nil)
		return
	}
	alias = strings.NewReplacer("\r", "", "\n", "").Replace(alias)

	var effective string
	if id == "local" {
		host, _ := os.Hostname()
		if alias == "" {
			_ = s.opts.Store.DeleteSetting(r.Context(), "local_node_alias")
			effective = host
		} else {
			if err := s.opts.Store.SetSetting(r.Context(), "local_node_alias", alias); err != nil {
				WriteError(w, http.StatusInternalServerError, "DB_ERROR", err.Error(), nil)
				return
			}
			effective = alias
		}
	} else {
		rec, err := s.opts.Store.GetNode(r.Context(), id)
		if err != nil || rec.Revoked {
			WriteError(w, http.StatusNotFound, "NODE_NOT_FOUND", "节点不存在", nil)
			return
		}
		effective = alias
		if effective == "" {
			effective = strings.TrimSpace(rec.Hostname)
			if effective == "" {
				effective = rec.ID
			}
		}
		if err := s.opts.Store.UpdateNodeName(r.Context(), id, effective); err != nil {
			WriteError(w, http.StatusInternalServerError, "DB_ERROR", err.Error(), nil)
			return
		}
	}

	_ = s.opts.Store.WriteAudit(r.Context(), claims.Username, claims.ClientIP, "node.update_alias", id, "success", effective)
	WriteJSON(w, http.StatusOK, map[string]any{
		"id":        id,
		"name":      effective,
		"has_alias": alias != "",
	})
}

const defaultInstallScriptURL = "https://raw.githubusercontent.com/NotPeppa/ZeroPanel/main/scripts/install.sh"

func isSafeCommandURL(raw string) bool {
	if raw == "" {
		return false
	}
	lower := strings.ToLower(raw)
	if !strings.HasPrefix(lower, "http://") && !strings.HasPrefix(lower, "https://") {
		return false
	}
	return !strings.ContainsAny(raw, " \t\r\n'\"`$;&|<>()\\")
}

func stripTrailingAdminEntry(rawURL, entry string) string {
	rawURL = strings.TrimRight(strings.TrimSpace(rawURL), "/")
	entry = strings.TrimRight(strings.TrimSpace(entry), "/")
	if entry != "" && entry != "/" && strings.HasSuffix(rawURL, entry) {
		return strings.TrimRight(strings.TrimSuffix(rawURL, entry), "/")
	}
	return rawURL
}

// handleCreateJoinToken issues a single-use 15-minute enrollment token and join CLI snippets (§15.2).
// Generated commands intentionally use Master's entryless origin URL (`https://host:port`) so sub-nodes never store or expose the admin Web safety entry.
func (s *CoreServer) handleCreateJoinToken(w http.ResponseWriter, r *http.Request) {
	claims, _ := ClaimsFromContext(r.Context())
	var req struct {
		Note             string `json:"note"`
		MasterURL        string `json:"master_url"`
		InstallScriptURL string `json:"install_script_url"`
	}
	_ = json.NewDecoder(http.MaxBytesReader(w, r.Body, 4096)).Decode(&req)

	cfgSnap := s.settings.CurrentConfig()
	if cfgSnap.Node.Role != "master" {
		WriteError(w, http.StatusBadRequest, "NOT_MASTER", "请先将当前面板升级为 Master 主控模式后再生成节点接入令牌", nil)
		return
	}

	mURL := stripTrailingAdminEntry(req.MasterURL, cfgSnap.Server.Entry)
	if mURL == "" {
		mURL = cfgSnap.OriginURL("")
	}
	if !isSafeCommandURL(mURL) {
		WriteError(w, http.StatusBadRequest, "INVALID_MASTER_URL", "Master 访问地址格式不合法（需为 http:// 或 https:// 且不含空白或特殊字符）", nil)
		return
	}

	scriptURL := strings.TrimSpace(req.InstallScriptURL)
	if scriptURL != "" {
		if !isSafeCommandURL(scriptURL) {
			WriteError(w, http.StatusBadRequest, "INVALID_SCRIPT_URL", "安装脚本地址格式不合法（需为 http:// 或 https://）", nil)
			return
		}
		_ = s.opts.Store.SetSetting(r.Context(), "install_script_url", scriptURL)
	} else {
		if saved, err := s.opts.Store.GetSetting(r.Context(), "install_script_url"); err == nil && isSafeCommandURL(strings.TrimSpace(saved)) {
			scriptURL = strings.TrimSpace(saved)
		} else if envURL := strings.TrimSpace(os.Getenv("ZP_INSTALL_SCRIPT_URL")); isSafeCommandURL(envURL) {
			scriptURL = envURL
		} else {
			scriptURL = defaultInstallScriptURL
		}
	}

	if _, _, _, err := node.EnsureClusterCA(cfgSnap.ClusterCACertPath(), cfgSnap.ClusterCAKeyPath()); err != nil {
		WriteError(w, http.StatusInternalServerError, "CA_INIT_FAILED", err.Error(), nil)
		return
	}

	plainToken, err := security.RandomToken(24)
	if err != nil {
		WriteError(w, http.StatusInternalServerError, "RNG_ERROR", err.Error(), nil)
		return
	}
	expiresAt := time.Now().UTC().Add(joinTokenTTL)
	if err := s.opts.Store.CreateJoinToken(r.Context(), security.SHA256Hex(plainToken), strings.TrimSpace(req.Note), claims.Username, expiresAt); err != nil {
		WriteError(w, http.StatusInternalServerError, "DB_ERROR", err.Error(), nil)
		return
	}

	tlsFlag := ""
	tlsFingerprint := ""
	if cfgSnap.Server.TLSMode == "self-signed" {
		if fp, fpErr := node.CertFileSHA256Fingerprint(cfgSnap.TLSCertPath()); fpErr == nil && fp != "" {
			tlsFingerprint = fp
			tlsFlag = " --fingerprint " + fp
		} else {
			tlsFlag = " --insecure"
		}
	}
	installJoinCmd := fmt.Sprintf("curl -fsSL %s | sudo sh -s -- join %s --token %s%s", scriptURL, mURL, plainToken, tlsFlag)
	joinCmd := fmt.Sprintf("sudo zp node join %s --token %s%s", mURL, plainToken, tlsFlag)

	_ = s.opts.Store.WriteAudit(r.Context(), claims.Username, claims.ClientIP, "node.create_join_token", "cluster", "success", req.Note)
	WriteJSON(w, http.StatusCreated, map[string]any{
		"token":                plainToken,
		"expires_at":           expiresAt,
		"master_url":           mURL,
		"tls_fingerprint":      tlsFingerprint,
		"install_script_url":   scriptURL,
		"install_join_command": installJoinCmd,
		"join_command":         joinCmd,
	})
}

// handleEnrollNode validates CSR + 15m single-use token, signs client cert with Cluster CA, and returns Master identity pubkey (§15.2).
func (s *CoreServer) handleEnrollNode(w http.ResponseWriter, r *http.Request) {
	isStealth := r.Header.Get(node.HeaderStealthAgentRoute) == "1"
	rejectPreAuth := func(status int, code, msg string) {
		if isStealth {
			w.WriteHeader(http.StatusNotFound)
			return
		}
		WriteError(w, status, code, msg, nil)
	}

	cfgSnap := s.settings.CurrentConfig()
	if cfgSnap.Node.Role != "master" {
		rejectPreAuth(http.StatusForbidden, "NOT_MASTER", "当前节点未开启 Master 多机主控模式")
		return
	}

	var req node.EnrollRequest
	if err := json.NewDecoder(http.MaxBytesReader(w, r.Body, 64*1024)).Decode(&req); err != nil {
		rejectPreAuth(http.StatusBadRequest, "INVALID_JSON", "请求格式无效")
		return
	}
	rawTok := strings.TrimSpace(req.Token)
	if rawTok == "" || strings.TrimSpace(req.CSRPEM) == "" {
		rejectPreAuth(http.StatusBadRequest, "MISSING_FIELDS", "缺少 token 或 CSR")
		return
	}
	if isStealth && strings.TrimSpace(r.Header.Get(node.HeaderEnrollToken)) != rawTok {
		w.WriteHeader(http.StatusNotFound)
		return
	}

	randSuffix, err := security.RandomToken(16)
	if err != nil {
		rejectPreAuth(http.StatusInternalServerError, "RNG_ERROR", err.Error())
		return
	}
	cleanSuffix := strings.ToLower(strings.NewReplacer("-", "", "_", "").Replace(randSuffix))
	if len(cleanSuffix) > 8 {
		cleanSuffix = cleanSuffix[:8]
	}
	nodeID := "node-" + cleanSuffix

	// Atomically consume single-use 15m token BEFORE any protocol or CSR responses so stealth probes get empty 404
	tokenNote, err := s.opts.Store.ConsumeJoinTokenReturningNote(r.Context(), security.SHA256Hex(rawTok), nodeID, time.Now())
	if err != nil {
		rejectPreAuth(http.StatusUnauthorized, "INVALID_JOIN_TOKEN", err.Error())
		return
	}

	// Protocol version compatibility check (§15.4)
	if req.ProtocolVersion > node.ProtocolVersion+2 {
		WriteError(w, http.StatusBadRequest, "PROTO_INCOMPATIBLE", "Agent 协议版本过高，请先升级 Master 节点", nil)
		return
	}

	caCert, caKey, caCertPEM, err := node.EnsureClusterCA(cfgSnap.ClusterCACertPath(), cfgSnap.ClusterCAKeyPath())
	if err != nil {
		WriteError(w, http.StatusInternalServerError, "CA_ERROR", err.Error(), nil)
		return
	}

	clientCertPEM, serialHex, err := node.SignAgentCSR([]byte(req.CSRPEM), nodeID, caCert, caKey)
	if err != nil {
		WriteError(w, http.StatusBadRequest, "CSR_SIGN_FAILED", err.Error(), nil)
		return
	}

	displayName := strings.TrimSpace(tokenNote)
	if displayName == "" {
		displayName = strings.TrimSpace(req.Hostname)
	}
	if displayName == "" {
		displayName = nodeID
	}
	now := time.Now().UTC()
	clientIP := clientIPFromHeader(r)
	if err := s.opts.Store.UpsertNode(r.Context(), &store.NodeRecord{
		ID:              nodeID,
		Name:            displayName,
		Hostname:        req.Hostname,
		OS:              req.OS,
		Arch:            req.Arch,
		Version:         req.Version,
		ProtocolVersion: req.ProtocolVersion,
		Address:         clientIP,
		CertSerial:      serialHex,
		Revoked:         false,
		LastSeenAt:      &now,
	}); err != nil {
		WriteError(w, http.StatusInternalServerError, "DB_ERROR", err.Error(), nil)
		return
	}

	pubB64 := base64.StdEncoding.EncodeToString(s.opts.Issuer.PublicKey())
	_ = s.opts.Store.WriteAudit(r.Context(), "agent-enroll", clientIP, "node.enroll", nodeID, "success", req.Hostname)

	WriteJSON(w, http.StatusCreated, node.EnrollResponse{
		NodeID:               nodeID,
		ClientCertPEM:        string(clientCertPEM),
		CACertPEM:            string(caCertPEM),
		MasterIdentityPubB64: pubB64,
		ProtocolVersion:      node.ProtocolVersion,
		StripEntryFromURL:    strings.TrimSpace(r.Header.Get("X-ZP-Entry")) != "",
	})
}

func (s *CoreServer) handleInternalMasterChallenge(w http.ResponseWriter, r *http.Request) {
	cfg := s.settings.CurrentConfig()
	if cfg.Node.Role != "master" || s.opts.Issuer == nil {
		w.WriteHeader(http.StatusNotFound)
		return
	}
	var req node.AuthorizeTunnelRequest
	if json.NewDecoder(http.MaxBytesReader(w, r.Body, 16*1024)).Decode(&req) != nil {
		w.WriteHeader(http.StatusNotFound)
		return
	}
	fp, err := node.NormalizeCertFingerprint(req.ChallengeFingerprint)
	if err != nil {
		w.WriteHeader(http.StatusNotFound)
		return
	}
	caPEM, err := os.ReadFile(cfg.ClusterCACertPath())
	if err != nil {
		w.WriteHeader(http.StatusNotFound)
		return
	}
	now := time.Now()
	serial, err := node.VerifyMasterChallengeRequest(req.NodeID, req.CertB64, req.Proof, caPEM, now)
	if err != nil {
		w.WriteHeader(http.StatusNotFound)
		return
	}
	rec, err := s.opts.Store.GetNode(r.Context(), req.NodeID)
	if err != nil || rec.Revoked || (rec.CertSerial != "" && !strings.EqualFold(rec.CertSerial, serial)) ||
		!s.consumeTunnelNonce("challenge:"+req.NodeID, req.Proof, now.Unix()) {
		w.WriteHeader(http.StatusNotFound)
		return
	}
	sig := s.opts.Issuer.SignMessage(node.MasterChallengeMessage(req.NodeID, req.Proof, fp))
	WriteJSON(w, http.StatusOK, node.MasterChallengeResponse{
		Fingerprint: fp,
		Signature:   base64.RawURLEncoding.EncodeToString(sig),
	})
}

// handleInternalAuthorizeNode is called by Master Gateway over core.sock during Agent `/_tunnel/ws` handshake (§15.2).
func (s *CoreServer) handleInternalAuthorizeNode(w http.ResponseWriter, r *http.Request) {
	cfgSnap := s.settings.CurrentConfig()
	if cfgSnap.Node.Role != "master" {
		WriteError(w, http.StatusForbidden, "NOT_MASTER", "not in master mode", nil)
		return
	}
	var req node.AuthorizeTunnelRequest
	if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
		WriteError(w, http.StatusBadRequest, "INVALID_JSON", err.Error(), nil)
		return
	}

	caCertPEM, err := os.ReadFile(cfgSnap.ClusterCACertPath())
	if err != nil {
		WriteError(w, http.StatusForbidden, "CA_MISSING", "cluster CA missing", nil)
		return
	}
	serialHex, err := node.VerifyTunnelHandshake(req.NodeID, req.CertB64, req.Proof, caCertPEM, time.Now())
	if err != nil {
		if s.opts.Logger != nil {
			s.opts.Logger.Warn("rejected agent tunnel handshake", "node", req.NodeID, "ip", req.RemoteAddr, "err", err)
		}
		WriteError(w, http.StatusUnauthorized, "TUNNEL_AUTH_FAILED", err.Error(), nil)
		return
	}
	if !s.consumeTunnelNonce(req.NodeID, req.Proof, time.Now().Unix()) {
		if s.opts.Logger != nil {
			s.opts.Logger.Warn("rejected replayed agent tunnel handshake nonce", "node", req.NodeID, "ip", req.RemoteAddr)
		}
		WriteError(w, http.StatusUnauthorized, "TUNNEL_REPLAY_DETECTED", "tunnel handshake proof replayed", nil)
		return
	}

	rec, err := s.opts.Store.GetNode(r.Context(), req.NodeID)
	if err != nil || rec.Revoked {
		WriteError(w, http.StatusForbidden, "NODE_REVOKED", "node unknown or certificate revoked", nil)
		return
	}
	if rec.CertSerial != "" && !strings.EqualFold(rec.CertSerial, serialHex) {
		WriteError(w, http.StatusForbidden, "CERT_SERIAL_MISMATCH", "certificate serial mismatch", nil)
		return
	}

	s.setNodeOnline(req.NodeID, true)
	_ = s.opts.Store.TouchNodeSeen(r.Context(), req.NodeID, req.RemoteAddr, req.AgentVersion)

	var masterProof, masterCertProof string
	if s.opts.Issuer != nil {
		sig := s.opts.Issuer.SignMessage(node.MasterTunnelProofMessage(req.NodeID, req.Proof, ""))
		masterProof = base64.RawURLEncoding.EncodeToString(sig)
		if cfgSnap.Server.TLSMode != "off" {
			if certFP, fpErr := node.CertFileSHA256Fingerprint(cfgSnap.TLSCertPath()); fpErr == nil && certFP != "" {
				csig := s.opts.Issuer.SignMessage(node.MasterTunnelProofMessage(req.NodeID, req.Proof, certFP))
				masterCertProof = base64.RawURLEncoding.EncodeToString(csig)
			}
		}
	}
	WriteJSON(w, http.StatusOK, node.AuthorizeTunnelResponse{
		Authorized:      true,
		MasterProof:     masterProof,
		MasterCertProof: masterCertProof,
	})
}

func (s *CoreServer) consumeTunnelNonce(nodeID, proof string, nowUnix int64) bool {
	parts := strings.Split(proof, ".")
	if len(parts) != 3 || parts[1] == "" {
		return false
	}
	key := nodeID + ":" + parts[1]
	s.tunnelNonceMu.Lock()
	defer s.tunnelNonceMu.Unlock()

	if len(s.tunnelNonces) > 4096 {
		for k, exp := range s.tunnelNonces {
			if nowUnix > exp {
				delete(s.tunnelNonces, k)
			}
		}
	}
	if exp, exists := s.tunnelNonces[key]; exists && nowUnix <= exp {
		return false
	}
	s.tunnelNonces[key] = nowUnix + 180
	return true
}

func (s *CoreServer) handleInternalHeartbeatNode(w http.ResponseWriter, r *http.Request) {
	var req node.HeartbeatTunnelRequest
	if err := json.NewDecoder(http.MaxBytesReader(w, r.Body, 128*1024)).Decode(&req); err != nil {
		WriteError(w, http.StatusBadRequest, "INVALID_JSON", err.Error(), nil)
		return
	}
	rec, err := s.opts.Store.GetNode(r.Context(), req.NodeID)
	if err != nil || rec.Revoked {
		s.setNodeOnline(req.NodeID, false)
		WriteJSON(w, http.StatusOK, node.HeartbeatTunnelResponse{Revoked: true})
		return
	}
	s.setNodeOnline(req.NodeID, req.Online)
	if req.Online {
		_ = s.opts.Store.TouchNodeSeen(r.Context(), req.NodeID, req.RemoteAddr, req.AgentVersion)
		if req.Telemetry != nil && req.Telemetry.Sampled {
			s.nodesMu.Lock()
			s.nodeTelemetry[req.NodeID] = *req.Telemetry
			s.nodesMu.Unlock()

			if s.notify != nil && !req.SkipAlertEval {
				dispHost := rec.Name
				if dispHost == "" {
					dispHost = req.Telemetry.Hostname
				}
				telCopy := *req.Telemetry
				nodeIDCopy := req.NodeID
				go func() {
					bgCtx := context.Background()
					s.notify.EvaluateResourceSampleWithNet(bgCtx, nodeIDCopy, dispHost, telCopy.CPUPercent, telCopy.MemPercent, telCopy.DiskPercent, telCopy.NetRxBps, telCopy.NetTxBps)
					if len(telCopy.ExpiringCerts) > 0 {
						remCerts := make([]notify.RemoteCertInfo, 0, len(telCopy.ExpiringCerts))
						for _, ec := range telCopy.ExpiringCerts {
							remCerts = append(remCerts, notify.RemoteCertInfo{
								ID:       ec.ID,
								Name:     ec.Name,
								Domains:  ec.Domains,
								NotAfter: ec.NotAfter,
							})
						}
						s.notify.EvaluateRemoteCertsExpiring(bgCtx, nodeIDCopy, dispHost, remCerts)
					}
				}()
			}
		}
	} else {
		s.nodesMu.Lock()
		delete(s.nodeTelemetry, req.NodeID)
		s.nodesMu.Unlock()
	}

	if s.notify != nil && !req.SkipAlertEval {
		recCopy := *rec
		onlineCopy := req.Online
		go func() {
			s.notify.ObserveNodeStatus(context.Background(), recCopy, onlineCopy)
		}()
	}

	WriteJSON(w, http.StatusOK, node.HeartbeatTunnelResponse{Revoked: false})
}

// handleInternalAgentTelemetry runs on Agent Core over core.sock when queried by Master's TunnelHub once per minute.
func (s *CoreServer) handleInternalAgentTelemetry(w http.ResponseWriter, r *http.Request) {
	snap := sampleQuickNodeTelemetry(r.Context(), s.opts.Store)
	WriteJSON(w, http.StatusOK, snap)
}

var agentNetSampleState struct {
	mu       sync.Mutex
	lastRx   uint64
	lastTx   uint64
	lastAt   time.Time
	lastRxBp uint64
	lastTxBp uint64
}

func sampleAgentNetRates(ctx context.Context) (rxBps, txBps uint64) {
	counters, err := gnet.IOCountersWithContext(ctx, false)
	if err != nil || len(counters) == 0 {
		return 0, 0
	}
	now := time.Now()
	rx := counters[0].BytesRecv
	tx := counters[0].BytesSent

	agentNetSampleState.mu.Lock()
	defer agentNetSampleState.mu.Unlock()
	if !agentNetSampleState.lastAt.IsZero() {
		elapsed := now.Sub(agentNetSampleState.lastAt).Seconds()
		if elapsed < 0.5 {
			return agentNetSampleState.lastRxBp, agentNetSampleState.lastTxBp
		}
		if rx >= agentNetSampleState.lastRx {
			rxBps = uint64(float64(rx-agentNetSampleState.lastRx) / elapsed)
		}
		if tx >= agentNetSampleState.lastTx {
			txBps = uint64(float64(tx-agentNetSampleState.lastTx) / elapsed)
		}
		agentNetSampleState.lastRxBp = rxBps
		agentNetSampleState.lastTxBp = txBps
	}
	agentNetSampleState.lastRx = rx
	agentNetSampleState.lastTx = tx
	agentNetSampleState.lastAt = now
	return rxBps, txBps
}

func sampleQuickNodeTelemetry(ctx context.Context, st *store.Store) node.AgentTelemetrySnapshot {
	hostname, _ := os.Hostname()
	var cpuPct, memPct, diskPct, load1 float64
	var memTotal, memUsed, diskTotal, diskUsed, uptimeSec uint64
	if pcts, err := cpu.PercentWithContext(ctx, 0, false); err == nil && len(pcts) > 0 {
		cpuPct = pcts[0]
	}
	if vm, err := mem.VirtualMemoryWithContext(ctx); err == nil && vm != nil {
		memTotal = vm.Total
		memUsed = vm.Used
		memPct = vm.UsedPercent
	}
	if du, err := disk.UsageWithContext(ctx, "/"); err == nil && du != nil {
		diskTotal = du.Total
		diskUsed = du.Used
		diskPct = du.UsedPercent
	}
	if avg, err := load.AvgWithContext(ctx); err == nil && avg != nil {
		load1 = avg.Load1
	}
	if up, err := host.UptimeWithContext(ctx); err == nil {
		uptimeSec = up
	}
	netRxBps, netTxBps := sampleAgentNetRates(ctx)

	var expCerts []node.ExpiringCertBrief
	if st != nil {
		if certs, err := st.ListCertificates(ctx); err == nil {
			for _, c := range certs {
				if !c.NotAfter.IsZero() && time.Until(c.NotAfter) <= 90*24*time.Hour {
					expCerts = append(expCerts, node.ExpiringCertBrief{
						ID:       c.ID,
						Name:     c.Name,
						Domains:  c.Domains,
						NotAfter: c.NotAfter,
					})
				}
			}
		}
	}

	return node.AgentTelemetrySnapshot{
		Sampled:       true,
		Hostname:      hostname,
		CPUCores:      runtime.NumCPU(),
		CPUPercent:    cpuPct,
		MemTotal:      memTotal,
		MemUsed:       memUsed,
		MemPercent:    memPct,
		DiskTotal:     diskTotal,
		DiskUsed:      diskUsed,
		DiskPercent:   diskPct,
		Load1:         load1,
		NetRxBps:      netRxBps,
		NetTxBps:      netTxBps,
		UptimeSec:     uptimeSec,
		ExpiringCerts: expCerts,
	}
}

// handleRevokeNode revokes an Agent's certificate and terminates its active tunnel (§15.4).
func (s *CoreServer) handleRevokeNode(w http.ResponseWriter, r *http.Request) {
	claims, _ := ClaimsFromContext(r.Context())
	id := strings.TrimSpace(r.PathValue("id"))
	if id == "" || id == "local" {
		WriteError(w, http.StatusBadRequest, "INVALID_NODE_ID", "不能移除本机节点", nil)
		return
	}
	if err := s.opts.Store.RevokeNode(r.Context(), id); err != nil {
		WriteError(w, http.StatusNotFound, "NODE_NOT_FOUND", "节点不存在", nil)
		return
	}
	s.setNodeOnline(id, false)
	if s.opts.DisconnectNodeFunc != nil {
		s.opts.DisconnectNodeFunc(id)
	}
	_ = s.opts.Store.WriteAudit(r.Context(), claims.Username, claims.ClientIP, "node.revoke", id, "success", "")
	WriteJSON(w, http.StatusOK, map[string]any{"revoked": true})
}

// handleBatchUpgradeNodes dispatches signed upgrade instructions to selected Agent nodes (§15.4).
func (s *CoreServer) handleBatchUpgradeNodes(w http.ResponseWriter, r *http.Request) {
	claims, _ := ClaimsFromContext(r.Context())
	var req struct {
		NodeIDs     []string `json:"node_ids"`
		Channel     string   `json:"channel"`
		ManifestURL string   `json:"manifest_url"`
	}
	if err := json.NewDecoder(http.MaxBytesReader(w, r.Body, 16384)).Decode(&req); err != nil {
		WriteError(w, http.StatusBadRequest, "INVALID_JSON", "请求格式无效", nil)
		return
	}
	if req.Channel != "beta" {
		req.Channel = "stable"
	}
	if strings.TrimSpace(req.ManifestURL) == "" {
		saved, _ := s.opts.Store.GetSetting(r.Context(), "update_manifest_url")
		req.ManifestURL = saved
	}

	var dispatched []string
	var skipped []string
	for _, nid := range req.NodeIDs {
		nid = strings.TrimSpace(nid)
		if nid == "" || nid == "local" {
			continue
		}
		if !s.isNodeOnline(nid) {
			skipped = append(skipped, nid)
			continue
		}
		dispatched = append(dispatched, nid)
	}

	_ = s.opts.Store.WriteAudit(r.Context(), claims.Username, claims.ClientIP, "node.batch_upgrade",
		strings.Join(dispatched, ","), "success", "channel="+req.Channel)

	WriteJSON(w, http.StatusOK, map[string]any{
		"channel":      req.Channel,
		"manifest_url": req.ManifestURL,
		"dispatched":   dispatched,
		"skipped":      skipped,
	})
}

// handleAgentUpgradeTrigger executes on an Agent node (via forwarded Master identity token) to self-check, verify Minisign, and upgrade (§15.4).
func (s *CoreServer) handleAgentUpgradeTrigger(w http.ResponseWriter, r *http.Request) {
	claims, _ := ClaimsFromContext(r.Context())
	var req struct {
		Channel     string `json:"channel"`
		ManifestURL string `json:"manifest_url"`
	}
	_ = json.NewDecoder(http.MaxBytesReader(w, r.Body, 8192)).Decode(&req)

	cfgSnap := s.settings.CurrentConfig()
	chk, err := lifecycle.CheckForUpdate(r.Context(), req.ManifestURL, req.Channel, cfgSnap.Paths.DataDir, nil)
	if err != nil {
		WriteError(w, http.StatusBadGateway, "AGENT_CHECK_FAILED", err.Error(), nil)
		return
	}
	if !chk.HasUpdate {
		WriteJSON(w, http.StatusOK, map[string]any{"status": "up_to_date", "version": chk.CurrentVersion})
		return
	}
	if chk.Asset.URL == "" || chk.Asset.SHA256 == "" {
		WriteError(w, http.StatusBadRequest, "MISSING_ASSET", "no release asset for "+chk.PlatformKey, nil)
		return
	}
	if err := lifecycle.SpawnDetachedUpgrade(s.opts.Platform, lifecycle.UpgradeSpec{
		ConfigPath:     s.opts.ConfigPath,
		TargetVersion:  chk.LatestVersion,
		DownloadURL:    chk.Asset.URL,
		ExpectedSHA256: chk.Asset.SHA256,
		Minisig:        chk.Asset.Minisig,
		Actor:          claims.Username,
	}); err != nil {
		WriteError(w, http.StatusInternalServerError, "SPAWN_UPGRADE_FAILED", err.Error(), nil)
		return
	}
	_ = s.opts.Store.WriteAudit(r.Context(), claims.Username, claims.ClientIP, "agent.upgrade_triggered", chk.LatestVersion, "success", "")
	WriteJSON(w, http.StatusAccepted, map[string]any{"status": "upgrading", "target_version": chk.LatestVersion})
}
