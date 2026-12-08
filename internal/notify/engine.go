package notify

import (
	"context"
	"encoding/json"
	"fmt"
	"os"
	"slices"
	"strings"
	"sync"
	"time"

	"github.com/NotPeppa/ZeroPanel/internal/security"
	"github.com/NotPeppa/ZeroPanel/internal/store"
)

const (
	notifySecretPurpose   = "notify-channel-secret"
	alertPolicySettingKey = "alert_policy_json"
	maxStoredNotifications = 500
)

// SecretKeysForType returns the secret field names stored inside SecretsEnc for a given channel type.
func SecretKeysForType(chType string) []string {
	switch strings.ToLower(strings.TrimSpace(chType)) {
	case "webhook", "feishu", "dingtalk":
		return []string{"webhook_url", "secret"}
	case "wecom":
		return []string{"webhook_url"}
	case "telegram":
		return []string{"bot_token"}
	case "wxpusher":
		return []string{"app_token"}
	case "bark":
		return []string{"device_key"}
	case "serverchan":
		return []string{"sendkey"}
	case "gotify":
		return []string{"app_token"}
	case "smtp":
		return []string{"password"}
	default:
		return nil
	}
}

type NodeResourceOverride struct {
	Enabled             bool    `json:"enabled"`
	CPUEnabled          bool    `json:"cpu_enabled"`
	CPUThreshold        float64 `json:"cpu_threshold"`
	CPUSustainMinutes   int     `json:"cpu_sustain_minutes"`
	MemEnabled          bool    `json:"mem_enabled"`
	MemThreshold        float64 `json:"mem_threshold"`
	MemSustainMinutes   int     `json:"mem_sustain_minutes"`
	DiskEnabled         bool    `json:"disk_enabled"`
	DiskThreshold       float64 `json:"disk_threshold"`
	NetUnit             string  `json:"net_unit"`
	NetTxEnabled        bool    `json:"net_tx_enabled"`
	NetTxThreshold      float64 `json:"net_tx_threshold"`
	NetTxSustainMinutes int     `json:"net_tx_sustain_minutes"`
	NetRxEnabled        bool    `json:"net_rx_enabled"`
	NetRxThreshold      float64 `json:"net_rx_threshold"`
	NetRxSustainMinutes int     `json:"net_rx_sustain_minutes"`
}

type AlertPolicy struct {
	Enabled              bool                            `json:"enabled"`
	CooldownMinutes      int                             `json:"cooldown_minutes"`
	NotifyRecovery       bool                            `json:"notify_recovery"`
	CPUEnabled           bool                            `json:"cpu_enabled"`
	CPUThreshold         float64                         `json:"cpu_threshold"`
	CPUSustainMinutes    int                             `json:"cpu_sustain_minutes"`
	MemEnabled           bool                            `json:"mem_enabled"`
	MemThreshold         float64                         `json:"mem_threshold"`
	MemSustainMinutes    int                             `json:"mem_sustain_minutes"`
	DiskEnabled          bool                            `json:"disk_enabled"`
	DiskThreshold        float64                         `json:"disk_threshold"`
	NetUnit              string                          `json:"net_unit"`
	NetTxEnabled         bool                            `json:"net_tx_enabled"`
	NetTxThreshold       float64                         `json:"net_tx_threshold"`
	NetTxSustainMinutes  int                             `json:"net_tx_sustain_minutes"`
	NetRxEnabled         bool                            `json:"net_rx_enabled"`
	NetRxThreshold       float64                         `json:"net_rx_threshold"`
	NetRxSustainMinutes  int                             `json:"net_rx_sustain_minutes"`
	NodeOverrides        map[string]NodeResourceOverride `json:"node_overrides"`
	CertExpiryEnabled    bool                            `json:"cert_expiry_enabled"`
	CertExpiryDays       int                             `json:"cert_expiry_days"`
	CertRenewFailEnabled bool                            `json:"cert_renew_fail_enabled"`
	CronFailEnabled      bool                            `json:"cron_fail_enabled"`
	BackupFailEnabled    bool                            `json:"backup_fail_enabled"`
	BackupSuccessEnabled bool                            `json:"backup_success_enabled"`
	LoginLockEnabled     bool                            `json:"login_lock_enabled"`
	LoginSuccessEnabled  bool                            `json:"login_success_enabled"`
	NodeOfflineEnabled   bool                            `json:"node_offline_enabled"`
	TitleTemplate        string                          `json:"title_template"`
	MarkdownTemplate     string                          `json:"markdown_template"`
	PlainTemplate        string                          `json:"plain_template"`
}

func DefaultAlertPolicy() AlertPolicy {
	return AlertPolicy{
		Enabled:              true,
		CooldownMinutes:      30,
		NotifyRecovery:       true,
		CPUEnabled:           true,
		CPUThreshold:         85,
		CPUSustainMinutes:    3,
		MemEnabled:           true,
		MemThreshold:         90,
		MemSustainMinutes:    3,
		DiskEnabled:          true,
		DiskThreshold:        85,
		NetUnit:              "mbps",
		NetTxEnabled:         false,
		NetTxThreshold:       100,
		NetTxSustainMinutes:  3,
		NetRxEnabled:         false,
		NetRxThreshold:       100,
		NetRxSustainMinutes:  3,
		NodeOverrides:        map[string]NodeResourceOverride{},
		CertExpiryEnabled:    true,
		CertExpiryDays:       14,
		CertRenewFailEnabled: true,
		CronFailEnabled:      true,
		BackupFailEnabled:    true,
		BackupSuccessEnabled: false,
		LoginLockEnabled:     true,
		LoginSuccessEnabled:  false,
		NodeOfflineEnabled:   true,
		TitleTemplate:        DefaultTitleTemplate,
		MarkdownTemplate:     DefaultMarkdownTemplate,
		PlainTemplate:        DefaultPlainTemplate,
	}
}

func sanitizeNetUnit(u string) string {
	if strings.EqualFold(strings.TrimSpace(u), "mbs") {
		return "mbs"
	}
	return "mbps"
}

func defaultNetThreshold(unit string) float64 {
	if unit == "mbs" {
		return 10
	}
	return 100
}

func convertBytesPerSecToUnit(bps uint64, unit string) (float64, string) {
	if sanitizeNetUnit(unit) == "mbs" {
		return float64(bps) / (1024.0 * 1024.0), "MB/s"
	}
	return (float64(bps) * 8.0) / 1_000_000.0, "Mbps"
}

func sanitizeNodeOverride(ov NodeResourceOverride) NodeResourceOverride {
	if ov.CPUSustainMinutes < 1 {
		ov.CPUSustainMinutes = 1
	}
	if ov.MemSustainMinutes < 1 {
		ov.MemSustainMinutes = 1
	}
	if ov.CPUThreshold <= 0 || ov.CPUThreshold > 100 {
		ov.CPUThreshold = 85
	}
	if ov.MemThreshold <= 0 || ov.MemThreshold > 100 {
		ov.MemThreshold = 90
	}
	if ov.DiskThreshold <= 0 || ov.DiskThreshold > 100 {
		ov.DiskThreshold = 85
	}
	ov.NetUnit = sanitizeNetUnit(ov.NetUnit)
	if ov.NetTxSustainMinutes < 1 {
		ov.NetTxSustainMinutes = 1
	}
	if ov.NetRxSustainMinutes < 1 {
		ov.NetRxSustainMinutes = 1
	}
	if ov.NetTxThreshold <= 0 {
		ov.NetTxThreshold = defaultNetThreshold(ov.NetUnit)
	}
	if ov.NetRxThreshold <= 0 {
		ov.NetRxThreshold = defaultNetThreshold(ov.NetUnit)
	}
	return ov
}

// EffectiveResourcePolicy resolves node-specific threshold overrides if configured, falling back to the global baseline.
func (pol AlertPolicy) EffectiveResourcePolicy(nodeID string) NodeResourceOverride {
	if nodeID == "" {
		nodeID = "local"
	}
	if pol.NodeOverrides != nil {
		if ov, ok := pol.NodeOverrides[nodeID]; ok {
			return sanitizeNodeOverride(ov)
		}
	}
	return sanitizeNodeOverride(NodeResourceOverride{
		Enabled:             true,
		CPUEnabled:          pol.CPUEnabled,
		CPUThreshold:        pol.CPUThreshold,
		CPUSustainMinutes:   pol.CPUSustainMinutes,
		MemEnabled:          pol.MemEnabled,
		MemThreshold:        pol.MemThreshold,
		MemSustainMinutes:   pol.MemSustainMinutes,
		DiskEnabled:         pol.DiskEnabled,
		DiskThreshold:       pol.DiskThreshold,
		NetUnit:             pol.NetUnit,
		NetTxEnabled:        pol.NetTxEnabled,
		NetTxThreshold:      pol.NetTxThreshold,
		NetTxSustainMinutes: pol.NetTxSustainMinutes,
		NetRxEnabled:        pol.NetRxEnabled,
		NetRxThreshold:      pol.NetRxThreshold,
		NetRxSustainMinutes: pol.NetRxSustainMinutes,
	})
}

func (pol AlertPolicy) FormatTemplates() FormatTemplates {
	return FormatTemplates{
		TitleTemplate:    defaultStr(pol.TitleTemplate, DefaultTitleTemplate),
		MarkdownTemplate: defaultStr(pol.MarkdownTemplate, DefaultMarkdownTemplate),
		PlainTemplate:    defaultStr(pol.PlainTemplate, DefaultPlainTemplate),
	}
}

type Engine struct {
	store   *store.Store
	sealBox *security.SealBox
	hooks   Hooks

	mu           sync.Mutex
	cpuStreaks   map[string]int
	memStreaks   map[string]int
	netTxStreaks map[string]int
	netRxStreaks map[string]int
	firingState  map[string]bool // event_key -> currently in firing state (for recovery notifications)
}

func NewEngine(st *store.Store, sealBox *security.SealBox, hooks Hooks) *Engine {
	return &Engine{
		store:        st,
		sealBox:      sealBox,
		hooks:        hooks,
		cpuStreaks:   make(map[string]int),
		memStreaks:   make(map[string]int),
		netTxStreaks: make(map[string]int),
		netRxStreaks: make(map[string]int),
		firingState:  make(map[string]bool),
	}
}

func (e *Engine) LoadPolicy(ctx context.Context) AlertPolicy {
	pol := DefaultAlertPolicy()
	if e == nil || e.store == nil {
		return pol
	}
	raw, err := e.store.GetSetting(ctx, alertPolicySettingKey)
	if err != nil || strings.TrimSpace(raw) == "" {
		return pol
	}
	_ = json.Unmarshal([]byte(raw), &pol)
	if pol.CooldownMinutes < 1 {
		pol.CooldownMinutes = 1
	}
	if pol.CPUSustainMinutes < 1 {
		pol.CPUSustainMinutes = 1
	}
	if pol.MemSustainMinutes < 1 {
		pol.MemSustainMinutes = 1
	}
	pol.NetUnit = sanitizeNetUnit(pol.NetUnit)
	if pol.NetTxSustainMinutes < 1 {
		pol.NetTxSustainMinutes = 1
	}
	if pol.NetRxSustainMinutes < 1 {
		pol.NetRxSustainMinutes = 1
	}
	if pol.NetTxThreshold <= 0 {
		pol.NetTxThreshold = defaultNetThreshold(pol.NetUnit)
	}
	if pol.NetRxThreshold <= 0 {
		pol.NetRxThreshold = defaultNetThreshold(pol.NetUnit)
	}
	if pol.CertExpiryDays < 1 {
		pol.CertExpiryDays = 7
	}
	if strings.TrimSpace(pol.TitleTemplate) == "" {
		pol.TitleTemplate = DefaultTitleTemplate
	}
	if strings.TrimSpace(pol.MarkdownTemplate) == "" {
		pol.MarkdownTemplate = DefaultMarkdownTemplate
	}
	if strings.TrimSpace(pol.PlainTemplate) == "" {
		pol.PlainTemplate = DefaultPlainTemplate
	}
	if pol.NodeOverrides == nil {
		pol.NodeOverrides = map[string]NodeResourceOverride{}
	} else {
		for k, ov := range pol.NodeOverrides {
			pol.NodeOverrides[k] = sanitizeNodeOverride(ov)
		}
	}
	return pol
}

func (e *Engine) SavePolicy(ctx context.Context, pol AlertPolicy) error {
	if err := ValidateTextTemplate(pol.TitleTemplate); err != nil {
		return fmt.Errorf("全局标题模板无效: %w", err)
	}
	if err := ValidateTextTemplate(pol.MarkdownTemplate); err != nil {
		return fmt.Errorf("全局 Markdown 正文模板无效: %w", err)
	}
	if err := ValidateTextTemplate(pol.PlainTemplate); err != nil {
		return fmt.Errorf("全局纯文本正文模板无效: %w", err)
	}
	if pol.CooldownMinutes < 1 {
		pol.CooldownMinutes = 1
	}
	if pol.CPUSustainMinutes < 1 {
		pol.CPUSustainMinutes = 1
	}
	if pol.MemSustainMinutes < 1 {
		pol.MemSustainMinutes = 1
	}
	pol.NetUnit = sanitizeNetUnit(pol.NetUnit)
	if pol.NetTxSustainMinutes < 1 {
		pol.NetTxSustainMinutes = 1
	}
	if pol.NetRxSustainMinutes < 1 {
		pol.NetRxSustainMinutes = 1
	}
	if pol.NetTxThreshold <= 0 {
		pol.NetTxThreshold = defaultNetThreshold(pol.NetUnit)
	}
	if pol.NetRxThreshold <= 0 {
		pol.NetRxThreshold = defaultNetThreshold(pol.NetUnit)
	}
	if pol.CertExpiryDays < 1 {
		pol.CertExpiryDays = 1
	}
	if pol.NodeOverrides == nil {
		pol.NodeOverrides = map[string]NodeResourceOverride{}
	} else {
		cleaned := make(map[string]NodeResourceOverride, len(pol.NodeOverrides))
		for k, ov := range pol.NodeOverrides {
			nk := strings.TrimSpace(k)
			if nk != "" {
				cleaned[nk] = sanitizeNodeOverride(ov)
			}
		}
		pol.NodeOverrides = cleaned
	}
	b, err := json.Marshal(pol)
	if err != nil {
		return err
	}
	return e.store.SetSetting(ctx, alertPolicySettingKey, string(b))
}

func (e *Engine) EncryptSecrets(sec map[string]string) (string, error) {
	if len(sec) == 0 || e.sealBox == nil {
		return "", nil
	}
	raw, err := json.Marshal(sec)
	if err != nil {
		return "", err
	}
	return e.sealBox.Encrypt(notifySecretPurpose, raw)
}

func (e *Engine) DecryptSecrets(secretsEnc string) (map[string]string, error) {
	if strings.TrimSpace(secretsEnc) == "" || e.sealBox == nil {
		return map[string]string{}, nil
	}
	plain, err := e.sealBox.Decrypt(notifySecretPurpose, secretsEnc)
	if err != nil {
		return nil, err
	}
	out := make(map[string]string)
	if err := json.Unmarshal(plain, &out); err != nil {
		return nil, err
	}
	return out, nil
}

// MaskedSecretsSummary returns non-sensitive hints (e.g. whether secret keys are set, or masked URL host) for UI editing.
func (e *Engine) MaskedSecretsSummary(ch store.NotifyChannelRecord) map[string]string {
	out := make(map[string]string)
	sec, err := e.DecryptSecrets(ch.SecretsEnc)
	if err != nil {
		return out
	}
	for k, v := range sec {
		if strings.TrimSpace(v) == "" {
			continue
		}
		if k == "webhook_url" {
			out[k] = maskURL(v)
		} else {
			out[k] = maskToken(v)
		}
	}
	return out
}

func maskURL(raw string) string {
	if len(raw) <= 24 {
		return "••••••••"
	}
	return raw[:20] + "••••••" + raw[len(raw)-4:]
}

func maskToken(raw string) string {
	if len(raw) <= 8 {
		return "••••••••"
	}
	return raw[:4] + "••••••" + raw[len(raw)-3:]
}

// resolveNodeName resolves the panel-configured custom display name for nodeID
// (settings["local_node_alias"] for "local", or nodes.name for enrolled Agent nodes),
// falling back to fallback, then nodes.hostname / OS hostname, then nodeID.
func (e *Engine) resolveNodeName(ctx context.Context, nodeID, fallback string) string {
	nodeID = strings.TrimSpace(nodeID)
	if nodeID == "" {
		nodeID = "local"
	}
	if e != nil && e.store != nil {
		if nodeID == "local" {
			if alias, err := e.store.GetSetting(ctx, "local_node_alias"); err == nil && strings.TrimSpace(alias) != "" {
				return strings.TrimSpace(alias)
			}
		} else {
			if rec, err := e.store.GetNode(ctx, nodeID); err == nil && rec != nil {
				if name := strings.TrimSpace(rec.Name); name != "" {
					return name
				}
				if strings.TrimSpace(fallback) == "" && strings.TrimSpace(rec.Hostname) != "" {
					return strings.TrimSpace(rec.Hostname)
				}
			}
		}
	}
	if fb := strings.TrimSpace(fallback); fb != "" {
		return fb
	}
	if nodeID == "local" {
		if host, err := os.Hostname(); err == nil && strings.TrimSpace(host) != "" {
			return strings.TrimSpace(host)
		}
	}
	return nodeID
}

// TestChannel sends a diagnostic test message to a single channel and updates its delivery status.
func (e *Engine) TestChannel(ctx context.Context, chID int64) (*store.NotificationRecord, error) {
	ch, err := e.store.GetNotifyChannel(ctx, chID)
	if err != nil {
		return nil, err
	}
	sec, err := e.DecryptSecrets(ch.SecretsEnc)
	if err != nil {
		return nil, fmt.Errorf("解密渠道密钥失败: %w", err)
	}
	nodeName := e.resolveNodeName(ctx, "local", "")
	now := time.Now()
	msg := Message{
		EventKey:  fmt.Sprintf("test.channel.%d", ch.ID),
		Category:  "test",
		Severity:  "info",
		NodeID:    "local",
		NodeName:  nodeName,
		Hostname:  nodeName,
		Title:     fmt.Sprintf("通知渠道连通性测试 (%s)", ch.Name),
		Body:      fmt.Sprintf("这是一条来自 ZeroPanel 的测试通知消息，当前渠道「%s (%s)」配置正常。", ch.Name, ch.Type),
		Timestamp: now,
	}

	pol := e.LoadPolicy(ctx)
	sendErr := SendChannelWithFormat(ctx, ch.Type, ch.Config, sec, msg, pol.FormatTemplates(), e.hooks)
	status := "success"
	errStr := ""
	if sendErr != nil {
		status = "failed"
		errStr = sendErr.Error()
	}
	_ = e.store.UpdateNotifyChannelStatus(ctx, ch.ID, status, errStr, now)

	rec, _ := e.store.CreateNotification(ctx, &store.NotificationRecord{
		Category: "test",
		Severity: "info",
		EventKey: msg.EventKey,
		NodeID:   "local",
		Title:    msg.Title,
		Body:     msg.Body,
		IsRead:   true,
		Deliveries: []store.ChannelDeliveryLog{
			{
				ChannelID:   ch.ID,
				ChannelName: ch.Name,
				ChannelType: ch.Type,
				Status:      status,
				Error:       errStr,
			},
		},
	}, maxStoredNotifications)

	if sendErr != nil {
		return rec, sendErr
	}
	return rec, nil
}

// Emit records an in-app notification (respecting CooldownMinutes per EventKey unless bypassCooldown is true)
// and dispatches it to all enabled subscribed channels.
func (e *Engine) Emit(ctx context.Context, msg Message, bypassCooldown bool) (*store.NotificationRecord, error) {
	if e == nil || e.store == nil {
		return nil, nil
	}
	pol := e.LoadPolicy(ctx)
	if !pol.Enabled && msg.Category != "test" {
		return nil, nil
	}

	msg.NodeID = strings.TrimSpace(msg.NodeID)
	if msg.NodeID == "" {
		msg.NodeID = "local"
	}
	fallbackName := strings.TrimSpace(msg.NodeName)
	if fallbackName == "" {
		fallbackName = strings.TrimSpace(msg.Hostname)
	}
	resolvedName := e.resolveNodeName(ctx, msg.NodeID, fallbackName)
	msg.NodeName = resolvedName
	msg.Hostname = resolvedName
	if msg.Timestamp.IsZero() {
		msg.Timestamp = time.Now()
	}

	// Persistent SQLite cooldown deduplication across restarts and CLI cron invocations
	if !bypassCooldown && msg.EventKey != "" && msg.Severity != "recovery" {
		if prev, err := e.store.GetLastNotificationByEventKey(ctx, msg.EventKey); err == nil && prev != nil {
			if prev.Severity != "recovery" && time.Since(prev.CreatedAt) < time.Duration(pol.CooldownMinutes)*time.Minute {
				return nil, nil
			}
		}
	}

	rec, err := e.store.CreateNotification(ctx, &store.NotificationRecord{
		Category: msg.Category,
		Severity: msg.Severity,
		EventKey: msg.EventKey,
		NodeID:   msg.NodeID,
		Title:    msg.Title,
		Body:     msg.Body,
	}, maxStoredNotifications)
	if err != nil {
		return nil, err
	}

	channels, err := e.store.ListNotifyChannels(ctx)
	if err != nil || len(channels) == 0 {
		return rec, nil
	}

	var deliveries []store.ChannelDeliveryLog
	now := time.Now()
	for _, ch := range channels {
		if !ch.Enabled || !channelSubscribes(ch.Events, msg.Category) {
			continue
		}
		sec, decErr := e.DecryptSecrets(ch.SecretsEnc)
		if decErr != nil {
			deliveries = append(deliveries, store.ChannelDeliveryLog{
				ChannelID:   ch.ID,
				ChannelName: ch.Name,
				ChannelType: ch.Type,
				Status:      "failed",
				Error:       decErr.Error(),
			})
			continue
		}
		cctx, cancel := context.WithTimeout(ctx, 15*time.Second)
		sendErr := SendChannelWithFormat(cctx, ch.Type, ch.Config, sec, msg, pol.FormatTemplates(), e.hooks)
		cancel()

		stStr := "success"
		errStr := ""
		if sendErr != nil {
			stStr = "failed"
			errStr = sendErr.Error()
		}
		_ = e.store.UpdateNotifyChannelStatus(ctx, ch.ID, stStr, errStr, now)
		deliveries = append(deliveries, store.ChannelDeliveryLog{
			ChannelID:   ch.ID,
			ChannelName: ch.Name,
			ChannelType: ch.Type,
			Status:      stStr,
			Error:       errStr,
		})
	}

	if len(deliveries) > 0 {
		rec.Deliveries = deliveries
		_ = e.store.UpdateNotificationDeliveries(ctx, rec.ID, deliveries)
	}
	return rec, nil
}

func channelSubscribes(events []string, category string) bool {
	if len(events) == 0 || slices.Contains(events, "*") {
		return true
	}
	return slices.Contains(events, category)
}

// EvaluateResourceSample checks CPU, Memory, and Disk thresholds (+ sustained streaks and hysteresis recovery).
func (e *Engine) EvaluateResourceSample(ctx context.Context, nodeID, hostname string, cpuPct, memPct, diskPct float64) {
	e.EvaluateResourceSampleWithNet(ctx, nodeID, hostname, cpuPct, memPct, diskPct, 0, 0)
}

// EvaluateResourceSampleWithNet checks CPU, Memory, Disk, and Network Rx/Tx bandwidth thresholds (+ sustained streaks and hysteresis recovery).
func (e *Engine) EvaluateResourceSampleWithNet(ctx context.Context, nodeID, hostname string, cpuPct, memPct, diskPct float64, netRxBps, netTxBps uint64) {
	if e == nil || e.store == nil {
		return
	}
	pol := e.LoadPolicy(ctx)
	if !pol.Enabled {
		return
	}
	if nodeID == "" {
		nodeID = "local"
	}
	eff := pol.EffectiveResourcePolicy(nodeID)
	cpuKey := "resource.cpu." + nodeID
	memKey := "resource.mem." + nodeID
	diskKey := "resource.disk." + nodeID
	netTxKey := "resource.net_tx." + nodeID
	netRxKey := "resource.net_rx." + nodeID

	if !eff.Enabled {
		e.mu.Lock()
		delete(e.cpuStreaks, nodeID)
		delete(e.memStreaks, nodeID)
		delete(e.netTxStreaks, nodeID)
		delete(e.netRxStreaks, nodeID)
		delete(e.firingState, cpuKey)
		delete(e.firingState, memKey)
		delete(e.firingState, diskKey)
		delete(e.firingState, netTxKey)
		delete(e.firingState, netRxKey)
		e.mu.Unlock()
		return
	}

	txVal, netUnitLabel := convertBytesPerSecToUnit(netTxBps, eff.NetUnit)
	rxVal, _ := convertBytesPerSecToUnit(netRxBps, eff.NetUnit)

	e.mu.Lock()
	// 1. CPU
	var fireCPU, recoverCPU bool
	if !eff.CPUEnabled {
		e.cpuStreaks[nodeID] = 0
		delete(e.firingState, cpuKey)
	} else if cpuPct >= eff.CPUThreshold {
		e.cpuStreaks[nodeID]++
		if e.cpuStreaks[nodeID] >= eff.CPUSustainMinutes {
			fireCPU = true
			e.firingState[cpuKey] = true
		}
	} else {
		e.cpuStreaks[nodeID] = 0
		if e.firingState[cpuKey] && cpuPct <= eff.CPUThreshold-3 {
			delete(e.firingState, cpuKey)
			recoverCPU = pol.NotifyRecovery
		}
	}

	// 2. Memory
	var fireMem, recoverMem bool
	if !eff.MemEnabled {
		e.memStreaks[nodeID] = 0
		delete(e.firingState, memKey)
	} else if memPct >= eff.MemThreshold {
		e.memStreaks[nodeID]++
		if e.memStreaks[nodeID] >= eff.MemSustainMinutes {
			fireMem = true
			e.firingState[memKey] = true
		}
	} else {
		e.memStreaks[nodeID] = 0
		if e.firingState[memKey] && memPct <= eff.MemThreshold-3 {
			delete(e.firingState, memKey)
			recoverMem = pol.NotifyRecovery
		}
	}

	// 3. Disk
	var fireDisk, recoverDisk bool
	if !eff.DiskEnabled {
		delete(e.firingState, diskKey)
	} else if diskPct >= eff.DiskThreshold {
		fireDisk = true
		e.firingState[diskKey] = true
	} else if e.firingState[diskKey] && diskPct <= eff.DiskThreshold-2 {
		delete(e.firingState, diskKey)
		recoverDisk = pol.NotifyRecovery
	}

	// 4. Outbound Upload Bandwidth (Tx)
	var fireNetTx, recoverNetTx bool
	if !eff.NetTxEnabled {
		e.netTxStreaks[nodeID] = 0
		delete(e.firingState, netTxKey)
	} else if txVal >= eff.NetTxThreshold {
		e.netTxStreaks[nodeID]++
		if e.netTxStreaks[nodeID] >= eff.NetTxSustainMinutes {
			fireNetTx = true
			e.firingState[netTxKey] = true
		}
	} else {
		e.netTxStreaks[nodeID] = 0
		if e.firingState[netTxKey] && txVal <= eff.NetTxThreshold*0.85 {
			delete(e.firingState, netTxKey)
			recoverNetTx = pol.NotifyRecovery
		}
	}

	// 5. Inbound Download Bandwidth (Rx)
	var fireNetRx, recoverNetRx bool
	if !eff.NetRxEnabled {
		e.netRxStreaks[nodeID] = 0
		delete(e.firingState, netRxKey)
	} else if rxVal >= eff.NetRxThreshold {
		e.netRxStreaks[nodeID]++
		if e.netRxStreaks[nodeID] >= eff.NetRxSustainMinutes {
			fireNetRx = true
			e.firingState[netRxKey] = true
		}
	} else {
		e.netRxStreaks[nodeID] = 0
		if e.firingState[netRxKey] && rxVal <= eff.NetRxThreshold*0.85 {
			delete(e.firingState, netRxKey)
			recoverNetRx = pol.NotifyRecovery
		}
	}
	e.mu.Unlock()

	if fireCPU {
		sev := "warning"
		if cpuPct >= 95 {
			sev = "critical"
		}
		_, _ = e.Emit(ctx, Message{
			EventKey: cpuKey,
			Category: "resource",
			Severity: sev,
			NodeID:   nodeID,
			Hostname: hostname,
			Title:    fmt.Sprintf("CPU 使用率持续过高 (%.1f%%)", cpuPct),
			Body:     fmt.Sprintf("节点 CPU 使用率已连续 %d 分钟达到 %.1f%%（告警阈值 %.0f%%），请检查异常高负载进程。", eff.CPUSustainMinutes, cpuPct, eff.CPUThreshold),
		}, false)
	} else if recoverCPU {
		_, _ = e.Emit(ctx, Message{
			EventKey: cpuKey,
			Category: "resource",
			Severity: "recovery",
			NodeID:   nodeID,
			Hostname: hostname,
			Title:    fmt.Sprintf("CPU 使用率已恢复正常 (%.1f%%)", cpuPct),
			Body:     fmt.Sprintf("节点 CPU 使用率已回落至 %.1f%%（低于告警阈值 %.0f%%）。", cpuPct, eff.CPUThreshold),
		}, true)
	}

	if fireMem {
		sev := "warning"
		if memPct >= 95 {
			sev = "critical"
		}
		_, _ = e.Emit(ctx, Message{
			EventKey: memKey,
			Category: "resource",
			Severity: sev,
			NodeID:   nodeID,
			Hostname: hostname,
			Title:    fmt.Sprintf("内存使用率持续过高 (%.1f%%)", memPct),
			Body:     fmt.Sprintf("节点物理内存使用率已连续 %d 分钟达到 %.1f%%（告警阈值 %.0f%%），谨防触发系统 OOM Killer。", eff.MemSustainMinutes, memPct, eff.MemThreshold),
		}, false)
	} else if recoverMem {
		_, _ = e.Emit(ctx, Message{
			EventKey: memKey,
			Category: "resource",
			Severity: "recovery",
			NodeID:   nodeID,
			Hostname: hostname,
			Title:    fmt.Sprintf("内存使用率已恢复正常 (%.1f%%)", memPct),
			Body:     fmt.Sprintf("节点内存使用率已回落至 %.1f%%。", memPct),
		}, true)
	}

	if fireDisk {
		sev := "warning"
		if diskPct >= 95 {
			sev = "critical"
		}
		_, _ = e.Emit(ctx, Message{
			EventKey: diskKey,
			Category: "resource",
			Severity: sev,
			NodeID:   nodeID,
			Hostname: hostname,
			Title:    fmt.Sprintf("磁盘空间使用率超标 (%.1f%%)", diskPct),
			Body:     fmt.Sprintf("根分区磁盘使用率已达 %.1f%%（告警阈值 %.0f%%），请及时清理大体积日志或旧备份文件。", diskPct, eff.DiskThreshold),
		}, false)
	} else if recoverDisk {
		_, _ = e.Emit(ctx, Message{
			EventKey: diskKey,
			Category: "resource",
			Severity: "recovery",
			NodeID:   nodeID,
			Hostname: hostname,
			Title:    fmt.Sprintf("磁盘空间使用率已回落正常 (%.1f%%)", diskPct),
			Body:     fmt.Sprintf("根分区磁盘使用率已降至 %.1f%%。", diskPct),
		}, true)
	}

	if fireNetTx {
		sev := "warning"
		if txVal >= eff.NetTxThreshold*1.5 {
			sev = "critical"
		}
		_, _ = e.Emit(ctx, Message{
			EventKey: netTxKey,
			Category: "resource",
			Severity: sev,
			NodeID:   nodeID,
			Hostname: hostname,
			Title:    fmt.Sprintf("出站上行带宽持续过高 (%.1f %s)", txVal, netUnitLabel),
			Body:     fmt.Sprintf("节点出站上行速率已连续 %d 分钟达到 %.1f %s（告警阈值 %.1f %s），请排查异常外发流量或高并发响应。", eff.NetTxSustainMinutes, txVal, netUnitLabel, eff.NetTxThreshold, netUnitLabel),
		}, false)
	} else if recoverNetTx {
		_, _ = e.Emit(ctx, Message{
			EventKey: netTxKey,
			Category: "resource",
			Severity: "recovery",
			NodeID:   nodeID,
			Hostname: hostname,
			Title:    fmt.Sprintf("出站上行带宽已恢复正常 (%.1f %s)", txVal, netUnitLabel),
			Body:     fmt.Sprintf("节点出站上行速率已回落至 %.1f %s（低于告警阈值 %.1f %s）。", txVal, netUnitLabel, eff.NetTxThreshold, netUnitLabel),
		}, true)
	}

	if fireNetRx {
		sev := "warning"
		if rxVal >= eff.NetRxThreshold*1.5 {
			sev = "critical"
		}
		_, _ = e.Emit(ctx, Message{
			EventKey: netRxKey,
			Category: "resource",
			Severity: sev,
			NodeID:   nodeID,
			Hostname: hostname,
			Title:    fmt.Sprintf("入站下行带宽持续过高 (%.1f %s)", rxVal, netUnitLabel),
			Body:     fmt.Sprintf("节点入站下行速率已连续 %d 分钟达到 %.1f %s（告警阈值 %.1f %s），请排查异常入站流量、大体积拉取或流量攻击。", eff.NetRxSustainMinutes, rxVal, netUnitLabel, eff.NetRxThreshold, netUnitLabel),
		}, false)
	} else if recoverNetRx {
		_, _ = e.Emit(ctx, Message{
			EventKey: netRxKey,
			Category: "resource",
			Severity: "recovery",
			NodeID:   nodeID,
			Hostname: hostname,
			Title:    fmt.Sprintf("入站下行带宽已恢复正常 (%.1f %s)", rxVal, netUnitLabel),
			Body:     fmt.Sprintf("节点入站下行速率已回落至 %.1f %s（低于告警阈值 %.1f %s）。", rxVal, netUnitLabel, eff.NetRxThreshold, netUnitLabel),
		}, true)
	}
}

	// EvaluateCertificatesExpiring checks SSL certificates approaching expiration within CertExpiryDays on local node.
func (e *Engine) EvaluateCertificatesExpiring(ctx context.Context) {
	if e == nil || e.store == nil {
		return
	}
	certs, err := e.store.ListCertificates(ctx)
	if err != nil {
		return
	}
	nodeName := e.resolveNodeName(ctx, "local", "")
	for _, c := range certs {
		e.checkSingleCertExpiry(ctx, "local", nodeName, c.ID, c.Name, c.Domains, c.NotAfter)
	}
}

// EvaluateRemoteCertsExpiring checks SSL certificates reported from a remote Agent sub-node.
func (e *Engine) EvaluateRemoteCertsExpiring(ctx context.Context, nodeID, hostname string, certs []RemoteCertInfo) {
	if e == nil || e.store == nil {
		return
	}
	for _, c := range certs {
		e.checkSingleCertExpiry(ctx, nodeID, hostname, c.ID, c.Name, c.Domains, c.NotAfter)
	}
}

type RemoteCertInfo struct {
	ID       int64
	Name     string
	Domains  []string
	NotAfter time.Time
}

func (e *Engine) checkSingleCertExpiry(ctx context.Context, nodeID, hostname string, certID int64, name string, domains []string, notAfter time.Time) {
	pol := e.LoadPolicy(ctx)
	if !pol.Enabled || !pol.CertExpiryEnabled || notAfter.IsZero() {
		return
	}
	if nodeID == "" {
		nodeID = "local"
	}
	daysLeft := int(time.Until(notAfter).Hours() / 24)
	if daysLeft > pol.CertExpiryDays {
		return
	}
	evKey := fmt.Sprintf("cert.expiring.%s.%d", nodeID, certID)
	if prev, err := e.store.GetLastNotificationByEventKey(ctx, evKey); err == nil && prev != nil {
		if time.Since(prev.CreatedAt) < 24*time.Hour {
			return
		}
	}
	sev := "warning"
	if daysLeft <= 3 {
		sev = "critical"
	}
	_, _ = e.Emit(ctx, Message{
		EventKey: evKey,
		Category: "cert",
		Severity: sev,
		NodeID:   nodeID,
		Hostname: hostname,
		Title:    fmt.Sprintf("SSL 证书即将到期 (%s)", name),
		Body:     fmt.Sprintf("证书「%s」(%s) 将于 %s 到期（剩余 %d 天），请检查自动续期状态或手动更新。", name, strings.Join(domains, ", "), notAfter.Local().Format("2006-01-02"), daysLeft),
	}, true)
}

// ObserveNodeStatus tracks Agent node online/offline state transitions and emits cluster alerts.
func (e *Engine) ObserveNodeStatus(ctx context.Context, node store.NodeRecord, isOnline bool) {
	if e == nil || e.store == nil || node.Revoked {
		return
	}
	pol := e.LoadPolicy(ctx)
	if !pol.Enabled || !pol.NodeOfflineEnabled {
		return
	}
	evKey := "cluster.node." + node.ID
	e.mu.Lock()
	wasFiring := e.firingState[evKey]
	var fireOffline, fireRecover bool
	if !isOnline && !wasFiring && node.LastSeenAt != nil && time.Since(*node.LastSeenAt) > 60*time.Second {
		e.firingState[evKey] = true
		fireOffline = true
	} else if isOnline && wasFiring {
		delete(e.firingState, evKey)
		fireRecover = pol.NotifyRecovery
	}
	e.mu.Unlock()

	nodeName := strings.TrimSpace(node.Name)
	if nodeName == "" {
		nodeName = e.resolveNodeName(ctx, node.ID, node.Hostname)
	}

	if fireOffline {
		_, _ = e.Emit(ctx, Message{
			EventKey: evKey,
			Category: "cluster",
			Severity: "critical",
			NodeID:   node.ID,
			NodeName: nodeName,
			Hostname: nodeName,
			Title:    fmt.Sprintf("集群子节点离线 (%s)", nodeName),
			Body:     fmt.Sprintf("受控节点「%s」(%s) 反向长连接心跳已超时中断，请检查目标机器网络或 zeropanel 服务状态。", nodeName, node.Address),
		}, false)
	} else if fireRecover {
		_, _ = e.Emit(ctx, Message{
			EventKey: evKey,
			Category: "cluster",
			Severity: "recovery",
			NodeID:   node.ID,
			NodeName: nodeName,
			Hostname: nodeName,
			Title:    fmt.Sprintf("集群子节点已恢复在线 (%s)", nodeName),
			Body:     fmt.Sprintf("受控节点「%s」已重新建立安全反向连接。", nodeName),
		}, true)
	}
}
