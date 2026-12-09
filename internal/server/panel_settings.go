package server

import (
	"context"
	"crypto/tls"
	"encoding/json"
	"errors"
	"fmt"
	"net"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"time"

	"github.com/NotPeppa/ZeroPanel/internal/config"
	"github.com/NotPeppa/ZeroPanel/internal/security"
)

const DefaultRollbackTimeout = 60 * time.Second

type PendingRollbackSnapshot struct {
	ID            string        `json:"id"`
	Actor         string        `json:"actor"`
	ClientIP      string        `json:"client_ip"`
	PrevConfig    config.Config `json:"prev_config"`
	PrevWhitelist string        `json:"prev_whitelist"`
	HadWhitelist  bool          `json:"had_whitelist"`
	CreatedAt     time.Time     `json:"created_at"`
	ExpiresAt     time.Time     `json:"expires_at"`
}

type PendingStateView struct {
	Active       bool   `json:"active"`
	PendingID    string `json:"pending_id,omitempty"`
	ExpiresAt    string `json:"expires_at,omitempty"`
	RemainingSec int    `json:"remaining_sec,omitempty"`
	AccessURL    string `json:"access_url,omitempty"`
}

type PanelSettingsPayload struct {
	PanelName     *string `json:"panel_name,omitempty"`
	PanelLogo     *string `json:"panel_logo,omitempty"`
	Listen        string  `json:"listen"`
	Port          int     `json:"port"`
	Entry         string  `json:"entry"`
	SafeMode      bool    `json:"safe_mode"`
	TLSMode       string  `json:"tls_mode"`
	Domain        string  `json:"domain"`
	CustomCertPEM string  `json:"custom_cert_pem,omitempty"`
	CustomKeyPEM  string  `json:"custom_key_pem,omitempty"`
	IPWhitelist        string  `json:"ip_whitelist"`
	SessionBindIP      bool    `json:"session_bind_ip"`
	TrustLoopbackProxy *bool   `json:"trust_loopback_proxy,omitempty"`
	RepoPolicy         string  `json:"repo_policy"`
}

type PanelSettingsCoordinator struct {
	mu              sync.Mutex
	cfgPath         string
	cfg             config.Config
	reloadGateway   func(newCfg *config.Config) error
	rollbackTimeout time.Duration
	pending         *PendingRollbackSnapshot
	timer           *time.Timer
	onRollbackAudit func(actor, ip, detail string)
}

func NewPanelSettingsCoordinator(
	cfgPath string,
	cfg *config.Config,
	reloadGateway func(newCfg *config.Config) error,
	timeout time.Duration,
	onRollbackAudit func(actor, ip, detail string),
) *PanelSettingsCoordinator {
	if timeout <= 0 {
		timeout = DefaultRollbackTimeout
	}
	var owned config.Config
	if cfg != nil {
		owned = *cfg
	}
	return &PanelSettingsCoordinator{
		cfgPath:         cfgPath,
		cfg:             owned,
		reloadGateway:   reloadGateway,
		rollbackTimeout: timeout,
		onRollbackAudit: onRollbackAudit,
	}
}

func PendingSnapshotFile(dataDir string) string {
	return filepath.Join(dataDir, "pending_rollback.json")
}

func (c *PanelSettingsCoordinator) CurrentConfig() config.Config {
	c.mu.Lock()
	defer c.mu.Unlock()
	return c.cfg
}

func (c *PanelSettingsCoordinator) ReplaceCurrentConfig(next config.Config) {
	c.mu.Lock()
	defer c.mu.Unlock()
	c.cfg = next
}

func (c *PanelSettingsCoordinator) Status(now time.Time) PendingStateView {
	c.mu.Lock()
	defer c.mu.Unlock()
	if c.pending == nil {
		return PendingStateView{Active: false}
	}
	rem := int(c.pending.ExpiresAt.Sub(now).Seconds())
	if rem < 0 {
		rem = 0
	}
	return PendingStateView{
		Active:       true,
		PendingID:    c.pending.ID,
		ExpiresAt:    c.pending.ExpiresAt.UTC().Format(time.RFC3339),
		RemainingSec: rem,
		AccessURL:    c.cfg.AccessURL(""),
	}
}

func validateWhitelistItems(raw string) error {
	for _, tok := range strings.FieldsFunc(raw, func(r rune) bool {
		return r == ',' || r == '\n' || r == ';' || r == ' '
	}) {
		tok = strings.TrimSpace(tok)
		if tok == "" {
			continue
		}
		if strings.Contains(tok, "/") {
			if _, _, err := net.ParseCIDR(tok); err != nil {
				return fmt.Errorf("无效的 CIDR 网段 %q", tok)
			}
		} else if net.ParseIP(tok) == nil {
			return fmt.Errorf("无效的 IP 地址 %q", tok)
		}
	}
	return nil
}

// ApplyFromWeb applies new panel settings immediately and arms a 60s auto-rollback timer if reachability settings changed (§10.8).
func (c *PanelSettingsCoordinator) ApplyFromWeb(
	ctx context.Context,
	actor, clientIP string,
	req PanelSettingsPayload,
	getWhitelist func(context.Context) (string, bool),
	setWhitelist func(context.Context, string) error,
) (PendingStateView, bool /* gatewayReloaded */, error) {
	if err := validateWhitelistItems(req.IPWhitelist); err != nil {
		return PendingStateView{}, false, err
	}

	c.mu.Lock()
	defer c.mu.Unlock()

	if c.pending != nil {
		return PendingStateView{}, false, errors.New("当前已有待确认的面板改动，请先确认或回滚后再修改")
	}

	prevCfg := c.cfg
	nextCfg := prevCfg
	if strings.TrimSpace(req.Listen) != "" {
		nextCfg.Server.Listen = strings.TrimSpace(req.Listen)
	}
	if req.Port > 0 {
		nextCfg.Server.Port = req.Port
	}
	if strings.TrimSpace(req.Entry) != "" {
		nextCfg.Server.Entry = config.NormalizeEntry(req.Entry)
	}
	nextCfg.Node.SafeMode = req.SafeMode
	if strings.TrimSpace(req.TLSMode) != "" {
		nextCfg.Server.TLSMode = strings.TrimSpace(req.TLSMode)
	}
	nextCfg.Server.Domain = strings.TrimSpace(req.Domain)
	if req.TrustLoopbackProxy != nil {
		nextCfg.Server.TrustLoopbackProxy = *req.TrustLoopbackProxy
	}
	nextCfg.Normalize()

	if err := nextCfg.Validate(); err != nil {
		return PendingStateView{}, false, err
	}

	// Validate & write custom TLS certificate if provided
	if nextCfg.Server.TLSMode == "custom" && req.CustomCertPEM != "" && req.CustomKeyPEM != "" {
		if _, err := tls.X509KeyPair([]byte(req.CustomCertPEM), []byte(req.CustomKeyPEM)); err != nil {
			return PendingStateView{}, false, fmt.Errorf("自定义 TLS 证书与私钥不匹配或格式无效: %w", err)
		}
		if err := os.MkdirAll(nextCfg.TLSDir(), 0o750); err != nil {
			return PendingStateView{}, false, err
		}
		if err := os.WriteFile(nextCfg.TLSCertPath(), []byte(req.CustomCertPEM), 0o644); err != nil {
			return PendingStateView{}, false, err
		}
		if err := os.WriteFile(nextCfg.TLSKeyPath(), []byte(req.CustomKeyPEM), 0o640); err != nil {
			return PendingStateView{}, false, err
		}
	} else if nextCfg.Server.TLSMode == "self-signed" {
		if err := security.EnsureSelfSignedCert(nextCfg.TLSCertPath(), nextCfg.TLSKeyPath(), nextCfg.Server.Domain); err != nil {
			return PendingStateView{}, false, err
		}
	}

	prevWL, hadWL := getWhitelist(ctx)
	normWL := strings.TrimSpace(req.IPWhitelist)

	serverChanged := prevCfg.Server != nextCfg.Server || prevCfg.Node.SafeMode != nextCfg.Node.SafeMode
	whitelistChanged := strings.TrimSpace(prevWL) != normWL
	riskyChanged := serverChanged || whitelistChanged

	if !riskyChanged {
		return PendingStateView{Active: false, AccessURL: c.cfg.AccessURL("")}, false, nil
	}

	pendingID, err := security.RandomToken(12)
	if err != nil {
		return PendingStateView{}, false, err
	}
	now := time.Now()
	snap := &PendingRollbackSnapshot{
		ID:            pendingID,
		Actor:         actor,
		ClientIP:      clientIP,
		PrevConfig:    prevCfg,
		PrevWhitelist: prevWL,
		HadWhitelist:  hadWL,
		CreatedAt:     now,
		ExpiresAt:     now.Add(c.rollbackTimeout),
	}

	// Persist crash-safe rollback journal before applying risky network changes
	if c.cfgPath != "" {
		if raw, err := json.Marshal(snap); err == nil {
			_ = os.WriteFile(PendingSnapshotFile(prevCfg.Paths.DataDir), raw, 0o600)
		}
	}

	if serverChanged {
		if c.cfgPath != "" {
			if err := nextCfg.Save(c.cfgPath); err != nil {
				_ = os.Remove(PendingSnapshotFile(prevCfg.Paths.DataDir))
				return PendingStateView{}, false, err
			}
		}
		if c.reloadGateway != nil {
			if err := c.reloadGateway(&nextCfg); err != nil {
				if c.cfgPath != "" {
					_ = prevCfg.Save(c.cfgPath)
				}
				_ = os.Remove(PendingSnapshotFile(prevCfg.Paths.DataDir))
				return PendingStateView{}, false, fmt.Errorf("应用新监听配置失败: %w", err)
			}
		}
		c.cfg = nextCfg
	}

	if whitelistChanged {
		if err := setWhitelist(ctx, normWL); err != nil {
			return PendingStateView{}, serverChanged, err
		}
	}

	c.pending = snap
	c.timer = time.AfterFunc(c.rollbackTimeout, func() {
		_ = c.Rollback(context.Background(), setWhitelist, true)
	})

	return PendingStateView{
		Active:       true,
		PendingID:    snap.ID,
		ExpiresAt:    snap.ExpiresAt.UTC().Format(time.RFC3339),
		RemainingSec: int(c.rollbackTimeout.Seconds()),
		AccessURL:    c.cfg.AccessURL(""),
	}, serverChanged, nil
}

func (c *PanelSettingsCoordinator) Confirm(pendingID string) error {
	c.mu.Lock()
	defer c.mu.Unlock()

	if c.pending == nil {
		return errors.New("当前没有待确认的改动")
	}
	if pendingID != "" && c.pending.ID != pendingID {
		return errors.New("确认令牌不匹配或已过期")
	}
	if c.timer != nil {
		c.timer.Stop()
		c.timer = nil
	}
	_ = os.Remove(PendingSnapshotFile(c.cfg.Paths.DataDir))
	c.pending = nil
	return nil
}

func (c *PanelSettingsCoordinator) Rollback(ctx context.Context, setWhitelist func(context.Context, string) error, auto bool) error {
	c.mu.Lock()
	snap := c.pending
	if snap == nil {
		c.mu.Unlock()
		return nil
	}
	if c.timer != nil {
		c.timer.Stop()
		c.timer = nil
	}
	c.pending = nil

	prev := snap.PrevConfig
	if c.cfgPath != "" {
		_ = prev.Save(c.cfgPath)
	}
	serverDiff := c.cfg.Server != prev.Server || c.cfg.Node.SafeMode != prev.Node.SafeMode
	c.cfg = prev
	if serverDiff && c.reloadGateway != nil {
		_ = c.reloadGateway(&prev)
	}
	if setWhitelist != nil {
		if snap.HadWhitelist {
			_ = setWhitelist(ctx, snap.PrevWhitelist)
		} else {
			_ = setWhitelist(ctx, "")
		}
	}
	_ = os.Remove(PendingSnapshotFile(prev.Paths.DataDir))
	auditFn := c.onRollbackAudit
	c.mu.Unlock()

	if auditFn != nil {
		reason := "manual_rollback"
		if auto {
			reason = "timeout_auto_rollback"
		}
		auditFn(snap.Actor, snap.ClientIP, reason)
	}
	return nil
}
