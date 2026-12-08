package notify

import (
	"bytes"
	"context"
	"encoding/json"
	"io"
	"net/http"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/NotPeppa/ZeroPanel/internal/security"
	"github.com/NotPeppa/ZeroPanel/internal/store"
)

type capturedReq struct {
	Method  string
	URL     string
	Headers http.Header
	Body    []byte
}

type mockTransport struct {
	mu       sync.Mutex
	requests []capturedReq
}

func (m *mockTransport) RoundTrip(req *http.Request) (*http.Response, error) {
	body, _ := io.ReadAll(req.Body)
	m.mu.Lock()
	m.requests = append(m.requests, capturedReq{
		Method:  req.Method,
		URL:     req.URL.String(),
		Headers: req.Header.Clone(),
		Body:    body,
	})
	m.mu.Unlock()

	// Return standard success envelopes for all upstream protocols
	respJSON := `{"code":0,"errcode":0,"ok":true,"msg":"ok"}`
	if strings.Contains(req.Host, "wxpusher") {
		respJSON = `{"code":1000,"msg":"处理成功","success":true}`
	} else if strings.Contains(req.Host, "api.day.app") {
		respJSON = `{"code":200,"message":"success"}`
	}
	return &http.Response{
		StatusCode: http.StatusOK,
		Header:     http.Header{"Content-Type": []string{"application/json"}},
		Body:       io.NopCloser(bytes.NewBufferString(respJSON)),
	}, nil
}

func TestAllTenNotificationDriversAndSignatures(t *testing.T) {
	ctx := context.Background()
	mt := &mockTransport{}
	var smtpCalled bool
	hooks := Hooks{
		HTTPClient: &http.Client{Transport: mt, Timeout: 5 * time.Second},
		SMTPFunc: func(ctx context.Context, cfg, secrets map[string]string, msg Message) error {
			if cfg["host"] != "smtp.example.com" || secrets["password"] != "smtp-pass-123" {
				t.Fatalf("unexpected smtp params: cfg=%v", cfg)
			}
			smtpCalled = true
			return nil
		},
	}

	sampleMsg := Message{
		EventKey:  "test.all",
		Category:  "resource",
		Severity:  "critical",
		NodeID:    "local",
		Hostname:  "prod-web-01",
		Title:     "CPU 负载过高",
		Body:      "CPU 持续达到 96.5%",
		Timestamp: time.Unix(1733500000, 0),
	}

	cases := []struct {
		chType  string
		cfg     map[string]string
		secrets map[string]string
	}{
		{
			chType:  "wxpusher",
			cfg:     map[string]string{"uids": "UID_aaa, UID_bbb", "topic_ids": "101, 202", "url": "https://panel.local"},
			secrets: map[string]string{"app_token": "AT_test_token_123456"},
		},
		{
			chType:  "feishu",
			cfg:     map[string]string{},
			secrets: map[string]string{"webhook_url": "https://open.feishu.cn/open-apis/bot/v2/hook/xxx", "secret": "feishu-sec"},
		},
		{
			chType:  "dingtalk",
			cfg:     map[string]string{},
			secrets: map[string]string{"webhook_url": "https://oapi.dingtalk.com/robot/send?access_token=abc", "secret": "SECdingtalk"},
		},
		{
			chType:  "wecom",
			cfg:     map[string]string{},
			secrets: map[string]string{"webhook_url": "https://qyapi.weixin.qq.com/cgi-bin/webhook/send?key=k1"},
		},
		{
			chType:  "telegram",
			cfg:     map[string]string{"chat_id": "-100998877", "thread_id": "42"},
			secrets: map[string]string{"bot_token": "123456:ABCDEF"},
		},
		{
			chType:  "bark",
			cfg:     map[string]string{"server_url": "https://api.day.app", "group": "ZeroPanel"},
			secrets: map[string]string{"device_key": "bark_dev_key"},
		},
		{
			chType:  "serverchan",
			cfg:     map[string]string{},
			secrets: map[string]string{"sendkey": "sctp8899t_v3_key"}, // Verifies ServerChan3 URL routing!
		},
		{
			chType:  "gotify",
			cfg:     map[string]string{"server_url": "https://gotify.example.com"},
			secrets: map[string]string{"app_token": "gotify_tok_99"},
		},
		{
			chType:  "webhook",
			cfg:     map[string]string{"headers_json": `{"X-Custom":"zp"}`},
			secrets: map[string]string{"webhook_url": "https://hooks.example.com/alert", "secret": "wh-hmac-key"},
		},
		{
			chType:  "smtp",
			cfg:     map[string]string{"host": "smtp.example.com", "port": "465", "username": "ops@example.com", "from": "ops@example.com", "to": "admin@example.com"},
			secrets: map[string]string{"password": "smtp-pass-123"},
		},
	}

	for _, tc := range cases {
		if err := ValidateChannelConfig(tc.chType, tc.cfg, tc.secrets); err != nil {
			t.Fatalf("ValidateChannelConfig(%s) failed: %v", tc.chType, err)
		}
		if err := SendChannel(ctx, tc.chType, tc.cfg, tc.secrets, sampleMsg, hooks); err != nil {
			t.Fatalf("SendChannel(%s) failed: %v", tc.chType, err)
		}
	}

	if !smtpCalled {
		t.Fatalf("expected smtp driver hook to be invoked")
	}
	if len(mt.requests) != 9 {
		t.Fatalf("expected 9 HTTP channel requests, got %d", len(mt.requests))
	}

	// Verify WxPusher payload shape
	var wxPayload map[string]any
	if err := json.Unmarshal(mt.requests[0].Body, &wxPayload); err != nil {
		t.Fatal(err)
	}
	if wxPayload["appToken"] != "AT_test_token_123456" || wxPayload["contentType"] != float64(3) {
		t.Fatalf("unexpected WxPusher payload: %+v", wxPayload)
	}
	uids, _ := wxPayload["uids"].([]any)
	topics, _ := wxPayload["topicIds"].([]any)
	if len(uids) != 2 || len(topics) != 2 {
		t.Fatalf("expected 2 uids and 2 topicIds in WxPusher payload, got uids=%v topics=%v", uids, topics)
	}

	// Verify Feishu sign field
	if !strings.Contains(string(mt.requests[1].Body), `"sign":`) {
		t.Fatalf("expected Feishu signed payload, got %s", string(mt.requests[1].Body))
	}
	// Verify DingTalk signed query string
	if !strings.Contains(mt.requests[2].URL, "timestamp=") || !strings.Contains(mt.requests[2].URL, "sign=") {
		t.Fatalf("expected DingTalk signed URL, got %s", mt.requests[2].URL)
	}
	// Verify ServerChan3 subdomain routing (sctp8899t... -> 8899.push.ft07.com)
	if !strings.HasPrefix(mt.requests[6].URL, "https://8899.push.ft07.com/send/") {
		t.Fatalf("expected ServerChan3 endpoint routing, got %s", mt.requests[6].URL)
	}
	// Verify Generic Webhook HMAC header & custom header
	if mt.requests[8].Headers.Get("X-Custom") != "zp" || !strings.HasPrefix(mt.requests[8].Headers.Get("X-ZeroPanel-Signature"), "sha256=") {
		t.Fatalf("expected Webhook custom + HMAC headers, got %+v", mt.requests[8].Headers)
	}
}

func TestAlertEngineCooldownSustainedThresholdAndRecovery(t *testing.T) {
	ctx := context.Background()
	tmp := t.TempDir()
	st, err := store.Open(filepath.Join(tmp, "panel.db"))
	if err != nil {
		t.Fatal(err)
	}
	defer st.Close()

	mk, err := security.LoadOrCreateSecretKey(filepath.Join(tmp, "secret.key"))
	if err != nil {
		t.Fatal(err)
	}
	sb, err := security.NewSealBox(mk)
	if err != nil {
		t.Fatal(err)
	}

	mt := &mockTransport{}
	eng := NewEngine(st, sb, Hooks{
		HTTPClient: &http.Client{Transport: mt, Timeout: 5 * time.Second},
	})

	secEnc, err := eng.EncryptSecrets(map[string]string{"app_token": "AT_real_secret_token_999"})
	if err != nil {
		t.Fatal(err)
	}
	ch, err := st.CreateNotifyChannel(ctx, &store.NotifyChannelRecord{
		Name:       "运维微信推送",
		Type:       "wxpusher",
		Enabled:    true,
		Config:     map[string]string{"uids": "UID_ops01"},
		SecretsEnc: secEnc,
		Events:     []string{"*"},
	})
	if err != nil {
		t.Fatal(err)
	}
	hints := eng.MaskedSecretsSummary(*ch)
	if strings.Contains(hints["app_token"], "real_secret") {
		t.Fatalf("expected masked secret hint, got %q", hints["app_token"])
	}

	pol := DefaultAlertPolicy()
	pol.CPUSustainMinutes = 2
	pol.CPUThreshold = 85
	pol.CooldownMinutes = 30
	pol.NotifyRecovery = true
	if err := eng.SavePolicy(ctx, pol); err != nil {
		t.Fatal(err)
	}

	// Sample 1 @ 91%: streak = 1 (< 2) -> must NOT alert yet
	eng.EvaluateResourceSample(ctx, "local", "web-01", 91.0, 40.0, 35.0)
	if len(mt.requests) != 0 {
		t.Fatalf("expected 0 alerts after 1st sample, got %d", len(mt.requests))
	}

	// Sample 2 @ 93%: streak = 2 -> FIRES alert!
	eng.EvaluateResourceSample(ctx, "local", "web-01", 93.0, 40.0, 35.0)
	if len(mt.requests) != 1 {
		t.Fatalf("expected 1 alert on 2nd sustained sample, got %d", len(mt.requests))
	}

	// Sample 3 @ 94% within 30m cooldown -> suppressed by cooldown!
	eng.EvaluateResourceSample(ctx, "local", "web-01", 94.0, 40.0, 35.0)
	if len(mt.requests) != 1 {
		t.Fatalf("expected cooldown to suppress duplicate CPU alert, got %d", len(mt.requests))
	}

	// Sample 4 @ 32% (recovered!) -> emits recovery notification bypassing cooldown!
	eng.EvaluateResourceSample(ctx, "local", "web-01", 32.0, 40.0, 35.0)
	if len(mt.requests) != 2 {
		t.Fatalf("expected recovery alert to be dispatched, got %d", len(mt.requests))
	}

	unread, err := st.CountUnreadNotifications(ctx)
	if err != nil || unread != 2 {
		t.Fatalf("expected 2 unread in-app notifications, got %d (err=%v)", unread, err)
	}

	// Multi-node Agent isolation: remote node-hk01 streaks & remote cert expiry fire independently of local!
	eng.EvaluateResourceSample(ctx, "node-hk01", "hk-edge-01", 96.0, 50.0, 40.0) // streak 1 on node-hk01
	if len(mt.requests) != 2 {
		t.Fatalf("expected node-hk01 sample 1 not to fire yet, got %d", len(mt.requests))
	}
	eng.EvaluateResourceSample(ctx, "node-hk01", "hk-edge-01", 97.0, 50.0, 40.0) // streak 2 on node-hk01 -> FIRES!
	if len(mt.requests) != 3 {
		t.Fatalf("expected node-hk01 sample 2 to dispatch alert via Master channel, got %d", len(mt.requests))
	}
	if !strings.Contains(string(mt.requests[2].Body), "hk-edge-01 (node-hk01)") {
		t.Fatalf("expected dispatched payload to identify Agent hk-edge-01 (node-hk01), got: %s", string(mt.requests[2].Body))
	}

	// Remote Agent expiring certificate reported via tunnel telemetry
	eng.EvaluateRemoteCertsExpiring(ctx, "node-hk01", "hk-edge-01", []RemoteCertInfo{
		{
			ID:       7,
			Name:     "api.hk.example.com",
			Domains:  []string{"api.hk.example.com"},
			NotAfter: time.Now().Add(5 * 24 * time.Hour),
		},
	})
	if len(mt.requests) != 4 {
		t.Fatalf("expected remote Agent expiring cert to dispatch alert, got %d", len(mt.requests))
	}
}

func TestCustomGlobalAndChannelTemplatesAndSafeWebhookJSON(t *testing.T) {
	ctx := context.Background()
	tmp := t.TempDir()
	st, err := store.Open(filepath.Join(tmp, "panel.db"))
	if err != nil {
		t.Fatal(err)
	}
	defer st.Close()

	mk, _ := security.LoadOrCreateSecretKey(filepath.Join(tmp, "secret.key"))
	sb, _ := security.NewSealBox(mk)
	mt := &mockTransport{}
	eng := NewEngine(st, sb, Hooks{
		HTTPClient: &http.Client{Transport: mt, Timeout: 5 * time.Second},
	})

	// 1. Validation rejects unknown template variables and invalid JSON body templates
	if err := ValidateTextTemplate("{{.DoesNotExist}}"); err == nil {
		t.Fatalf("expected unknown variable to fail ValidateTextTemplate")
	}
	if err := ValidateWebhookJSONTemplate(`{"broken": "{{.Title}}`); err == nil {
		t.Fatalf("expected malformed JSON template to fail ValidateWebhookJSONTemplate")
	}

	// 2. Save custom global format templates (testing shorthand {{Title}} without dot too!)
	pol := DefaultAlertPolicy()
	pol.TitleTemplate = "[生产环境] {{Title}}"
	pol.MarkdownTemplate = "告警主机: {{NodeDisplay}} | 详情: {{.Body}}"
	if err := eng.SavePolicy(ctx, pol); err != nil {
		t.Fatalf("SavePolicy with custom templates failed: %v", err)
	}

	// Channel A: WxPusher inheriting global format
	wxSec, _ := eng.EncryptSecrets(map[string]string{"app_token": "AT_wx1"})
	_, _ = st.CreateNotifyChannel(ctx, &store.NotifyChannelRecord{
		Name:       "微信全局格式",
		Type:       "wxpusher",
		Enabled:    true,
		Config:     map[string]string{"uids": "UID_1"},
		SecretsEnc: wxSec,
		Events:     []string{"*"},
	})

	// Channel B: DingTalk overriding title with required DingTalk security keyword
	dtSec, _ := eng.EncryptSecrets(map[string]string{"webhook_url": "https://oapi.dingtalk.com/robot/send?access_token=dt1"})
	_, _ = st.CreateNotifyChannel(ctx, &store.NotifyChannelRecord{
		Name:    "钉钉关键词专属格式",
		Type:    "dingtalk",
		Enabled: true,
		Config: map[string]string{
			"title_template": "[钉钉监控关键词] {{.Title}}",
			"body_template":  "【钉钉监控关键词】{{.Hostname}}: {{.Body}}",
		},
		SecretsEnc: dtSec,
		Events:     []string{"*"},
	})

	// Channel C: Generic Webhook with custom JSON payload template & tricky multi-line/quoted message
	whCfg := map[string]string{
		"webhook_body_template": `{"topic":"ops","subject":"{{.RenderedTitle}}","detail":"{{.Body}}","ts":{{.Timestamp}}}`,
	}
	whSecMap := map[string]string{"webhook_url": "https://hooks.example.com/custom"}
	if err := ValidateChannelConfig("webhook", whCfg, whSecMap); err != nil {
		t.Fatalf("ValidateChannelConfig(custom webhook) failed: %v", err)
	}
	whSec, _ := eng.EncryptSecrets(whSecMap)
	_, _ = st.CreateNotifyChannel(ctx, &store.NotifyChannelRecord{
		Name:       "自研平台JSON",
		Type:       "webhook",
		Enabled:    true,
		Config:     whCfg,
		SecretsEnc: whSec,
		Events:     []string{"*"},
	})

	_, err = eng.Emit(ctx, Message{
		EventKey: "cron.fail.99",
		Category: "cron",
		Severity: "warning",
		NodeID:   "node-bj01",
		Hostname: "bj-app-01",
		Title:    "备份脚本失败",
		Body:     "报错: \"permission denied\"\n路径: /data/backup",
	}, true)
	if err != nil {
		t.Fatalf("Emit failed: %v", err)
	}
	if len(mt.requests) != 3 {
		t.Fatalf("expected 3 channel deliveries, got %d", len(mt.requests))
	}

	// Verify WxPusher used global template
	if !strings.Contains(string(mt.requests[0].Body), "[生产环境] 备份脚本失败") ||
		!strings.Contains(string(mt.requests[0].Body), "告警主机: bj-app-01 (node-bj01)") {
		t.Fatalf("expected WxPusher to use global template, got: %s", string(mt.requests[0].Body))
	}

	// Verify DingTalk used its per-channel keyword override
	if !strings.Contains(string(mt.requests[1].Body), "[钉钉监控关键词] 备份脚本失败") ||
		!strings.Contains(string(mt.requests[1].Body), "【钉钉监控关键词】bj-app-01:") {
		t.Fatalf("expected DingTalk to use per-channel override, got: %s", string(mt.requests[1].Body))
	}

	// Verify Webhook produced 100% valid JSON despite quotes and newlines in Body!
	var customJSON map[string]any
	if err := json.Unmarshal(mt.requests[2].Body, &customJSON); err != nil {
		t.Fatalf("custom webhook body is not valid JSON: %v\nraw=%s", err, string(mt.requests[2].Body))
	}
	if customJSON["subject"] != "[生产环境] 备份脚本失败" || !strings.Contains(customJSON["detail"].(string), `"permission denied"`) {
		t.Fatalf("unexpected custom webhook JSON fields: %+v", customJSON)
	}
}

func TestPerNodeResourceThresholdOverridesAndMute(t *testing.T) {
	ctx := context.Background()
	tmp := t.TempDir()
	st, err := store.Open(filepath.Join(tmp, "panel.db"))
	if err != nil {
		t.Fatal(err)
	}
	defer st.Close()

	mk, _ := security.LoadOrCreateSecretKey(filepath.Join(tmp, "secret.key"))
	sb, _ := security.NewSealBox(mk)
	mt := &mockTransport{}
	eng := NewEngine(st, sb, Hooks{
		HTTPClient: &http.Client{Transport: mt, Timeout: 5 * time.Second},
	})

	secEnc, _ := eng.EncryptSecrets(map[string]string{"app_token": "AT_override_test"})
	_, _ = st.CreateNotifyChannel(ctx, &store.NotifyChannelRecord{
		Name:       "WxPusher",
		Type:       "wxpusher",
		Enabled:    true,
		Config:     map[string]string{"uids": "UID_1"},
		SecretsEnc: secEnc,
		Events:     []string{"*"},
	})

	pol := DefaultAlertPolicy()
	pol.MemEnabled = true
	pol.MemThreshold = 85
	pol.MemSustainMinutes = 1
	pol.NodeOverrides = map[string]NodeResourceOverride{
		// Host DB node: stricter 75% memory alert
		"local": {
			Enabled:           true,
			CPUEnabled:        true,
			CPUThreshold:      80,
			CPUSustainMinutes: 1,
			MemEnabled:        true,
			MemThreshold:      75,
			MemSustainMinutes: 1,
			DiskEnabled:       true,
			DiskThreshold:     80,
		},
		// 1G lightweight proxy node: relaxed 95% memory threshold
		"node-tiny1g": {
			Enabled:           true,
			CPUEnabled:        true,
			CPUThreshold:      90,
			CPUSustainMinutes: 1,
			MemEnabled:        true,
			MemThreshold:      95,
			MemSustainMinutes: 1,
			DiskEnabled:       true,
			DiskThreshold:     90,
		},
		// Staging build node: resource alerts muted
		"node-ci": {
			Enabled: false,
		},
	}
	if err := eng.SavePolicy(ctx, pol); err != nil {
		t.Fatalf("SavePolicy failed: %v", err)
	}

	// 1. Muted node-ci at 99% across the board -> 0 alerts
	eng.EvaluateResourceSample(ctx, "node-ci", "ci-runner", 99.0, 99.0, 99.0)
	if len(mt.requests) != 0 {
		t.Fatalf("expected muted node-ci to emit 0 alerts, got %d", len(mt.requests))
	}

	// 2. Relaxed node-tiny1g at 90% memory (> global 85%, but < override 95%) -> 0 alerts
	eng.EvaluateResourceSample(ctx, "node-tiny1g", "hk-1g", 30.0, 90.0, 40.0)
	if len(mt.requests) != 0 {
		t.Fatalf("expected node-tiny1g at 90%% (< 95%% override) not to fire, got %d", len(mt.requests))
	}

	// 3. Strict local node at 78% memory (< global 85%, but >= local override 75%) -> FIRES!
	eng.EvaluateResourceSample(ctx, "local", "master-db", 25.0, 78.0, 40.0)
	if len(mt.requests) != 1 {
		t.Fatalf("expected local at 78%% (>= 75%% override) to fire, got %d", len(mt.requests))
	}
	if !strings.Contains(string(mt.requests[0].Body), "告警阈值 75%") {
		t.Fatalf("expected local alert body to cite 75%% override threshold, got: %s", string(mt.requests[0].Body))
	}

	// 4. Unconfigured node-default inherits global 85% -> 88% FIRES with 85% threshold!
	eng.EvaluateResourceSample(ctx, "node-default", "sg-web", 20.0, 88.0, 30.0)
	if len(mt.requests) != 2 {
		t.Fatalf("expected node-default to inherit global 85%% threshold and fire, got %d", len(mt.requests))
	}
	if !strings.Contains(string(mt.requests[1].Body), "告警阈值 85%") {
		t.Fatalf("expected node-default alert body to cite global 85%% threshold, got: %s", string(mt.requests[1].Body))
	}
}

func TestNetworkBandwidthAlertsUnitsOverridesAndRecovery(t *testing.T) {
	ctx := context.Background()
	tmp := t.TempDir()
	st, err := store.Open(filepath.Join(tmp, "panel.db"))
	if err != nil {
		t.Fatal(err)
	}
	defer st.Close()

	mk, err := security.LoadOrCreateSecretKey(filepath.Join(tmp, "secret.key"))
	if err != nil {
		t.Fatal(err)
	}
	sb, err := security.NewSealBox(mk)
	if err != nil {
		t.Fatal(err)
	}

	mt := &mockTransport{}
	eng := NewEngine(st, sb, Hooks{
		HTTPClient: &http.Client{Transport: mt, Timeout: 5 * time.Second},
	})

	secEnc, _ := eng.EncryptSecrets(map[string]string{"app_token": "AT_net_bandwidth_test"})
	_, _ = st.CreateNotifyChannel(ctx, &store.NotifyChannelRecord{
		Name:       "带宽告警通知",
		Type:       "wxpusher",
		Enabled:    true,
		Config:     map[string]string{"uids": "UID_net"},
		SecretsEnc: secEnc,
		Events:     []string{"resource"},
	})

	pol := DefaultAlertPolicy()
	pol.NotifyRecovery = true
	pol.NetUnit = "mbps"
	pol.NetTxEnabled = true
	pol.NetTxThreshold = 100 // 100 Mbps = 12,500,000 B/s
	pol.NetTxSustainMinutes = 2
	pol.NetRxEnabled = false
	pol.NodeOverrides = map[string]NodeResourceOverride{
		// Sub-node configured in MB/s for inbound Rx
		"node-cdn": {
			Enabled:             true,
			NetUnit:             "mbs",
			NetRxEnabled:        true,
			NetRxThreshold:      20, // 20 MB/s = 20 * 1024 * 1024 B/s
			NetRxSustainMinutes: 1,
		},
	}
	if err := eng.SavePolicy(ctx, pol); err != nil {
		t.Fatalf("SavePolicy failed: %v", err)
	}

	// 1. Local Tx @ 120 Mbps (15,000,000 B/s) sample 1 -> streak 1 (< 2) -> no alert yet
	eng.EvaluateResourceSampleWithNet(ctx, "local", "master-sg", 10, 20, 30, 0, 15_000_000)
	if len(mt.requests) != 0 {
		t.Fatalf("expected 0 alerts on 1st Tx sample, got %d", len(mt.requests))
	}

	// 2. Local Tx @ 160 Mbps (20,000,000 B/s >= 1.5x threshold -> critical) sample 2 -> FIRES!
	eng.EvaluateResourceSampleWithNet(ctx, "local", "master-sg", 10, 20, 30, 0, 20_000_000)
	if len(mt.requests) != 1 {
		t.Fatalf("expected 1 Tx alert on 2nd sustained sample, got %d", len(mt.requests))
	}
	if !strings.Contains(string(mt.requests[0].Body), "出站上行带宽持续过高") || !strings.Contains(string(mt.requests[0].Body), "160.0 Mbps") {
		t.Fatalf("unexpected Tx alert body: %s", string(mt.requests[0].Body))
	}

	// 3. Local Tx drops slightly to 92 Mbps (> 85 Mbps hysteresis threshold) -> stays in firing state, no premature recovery
	eng.EvaluateResourceSampleWithNet(ctx, "local", "master-sg", 10, 20, 30, 0, 11_500_000)
	if len(mt.requests) != 1 {
		t.Fatalf("expected hysteresis to prevent premature recovery at 92 Mbps, got %d", len(mt.requests))
	}

	// 4. Local Tx drops to 24 Mbps (<= 85 Mbps hysteresis) -> emits recovery notification!
	eng.EvaluateResourceSampleWithNet(ctx, "local", "master-sg", 10, 20, 30, 0, 3_000_000)
	if len(mt.requests) != 2 {
		t.Fatalf("expected Tx recovery notification, got %d", len(mt.requests))
	}
	if !strings.Contains(string(mt.requests[1].Body), "出站上行带宽已恢复正常") {
		t.Fatalf("unexpected Tx recovery body: %s", string(mt.requests[1].Body))
	}

	// 5. Sub-node `node-cdn` inbound Rx @ 25 MB/s (override in MB/s, sustain 1m) -> FIRES in MB/s!
	eng.EvaluateResourceSampleWithNet(ctx, "node-cdn", "cdn-hk", 15, 25, 30, 25*1024*1024, 0)
	if len(mt.requests) != 3 {
		t.Fatalf("expected node-cdn MB/s Rx override alert to fire, got %d", len(mt.requests))
	}
	if !strings.Contains(string(mt.requests[2].Body), "入站下行带宽持续过高") || !strings.Contains(string(mt.requests[2].Body), "25.0 MB/s") {
		t.Fatalf("unexpected node-cdn Rx alert body: %s", string(mt.requests[2].Body))
	}
}

func TestNotificationsPreferCustomNodeNamesOverHostname(t *testing.T) {
	ctx := context.Background()
	tmp := t.TempDir()
	st, err := store.Open(filepath.Join(tmp, "panel.db"))
	if err != nil {
		t.Fatal(err)
	}
	defer st.Close()

	mk, err := security.LoadOrCreateSecretKey(filepath.Join(tmp, "secret.key"))
	if err != nil {
		t.Fatal(err)
	}
	sb, err := security.NewSealBox(mk)
	if err != nil {
		t.Fatal(err)
	}

	// Configure custom local alias and an enrolled Agent node with distinct custom Name vs OS Hostname
	if err := st.SetSetting(ctx, "local_node_alias", "北京主控机"); err != nil {
		t.Fatal(err)
	}
	pastSeen := time.Now().Add(-5 * time.Minute)
	agentNode := &store.NodeRecord{
		ID:         "node-hk01",
		Name:       "香港生产网关",
		Hostname:   "ecs-hk-raw-host",
		Address:    "203.0.113.10",
		LastSeenAt: &pastSeen,
	}
	if err := st.UpsertNode(ctx, agentNode); err != nil {
		t.Fatal(err)
	}

	mt := &mockTransport{}
	eng := NewEngine(st, sb, Hooks{
		HTTPClient: &http.Client{Transport: mt, Timeout: 5 * time.Second},
	})

	whSec, _ := eng.EncryptSecrets(map[string]string{"webhook_url": "https://hooks.example.com/notify"})
	ch, err := st.CreateNotifyChannel(ctx, &store.NotifyChannelRecord{
		Name:       "标准Webhook",
		Type:       "webhook",
		Enabled:    true,
		Config:     map[string]string{},
		SecretsEnc: whSec,
		Events:     []string{"*"},
	})
	if err != nil {
		t.Fatal(err)
	}

	pol := DefaultAlertPolicy()
	pol.CPUSustainMinutes = 1
	pol.CPUThreshold = 80
	pol.NodeOfflineEnabled = true
	pol.NotifyRecovery = true
	if err := eng.SavePolicy(ctx, pol); err != nil {
		t.Fatal(err)
	}

	// 1. TestChannel should use local_node_alias
	if _, err := eng.TestChannel(ctx, ch.ID); err != nil {
		t.Fatalf("TestChannel failed: %v", err)
	}
	var payload map[string]any
	if err := json.Unmarshal(mt.requests[0].Body, &payload); err != nil {
		t.Fatal(err)
	}
	if payload["node_name"] != "北京主控机" || payload["hostname"] != "北京主控机" {
		t.Fatalf("expected TestChannel to use local custom alias, got payload: %+v", payload)
	}
	if !strings.Contains(payload["markdown"].(string), "北京主控机 (local)") {
		t.Fatalf("expected TestChannel markdown to show local custom alias, got: %s", payload["markdown"])
	}

	// 2. Direct Emit without Hostname (like login / backup / cron notifications) should use local_node_alias
	if _, err := eng.Emit(ctx, Message{
		EventKey: "security.login_ok.1.2.3.4",
		Category: "security",
		Severity: "info",
		Title:    "管理员登录面板",
		Body:     "登录成功",
	}, true); err != nil {
		t.Fatal(err)
	}
	payload = map[string]any{}
	if err := json.Unmarshal(mt.requests[1].Body, &payload); err != nil {
		t.Fatal(err)
	}
	if payload["node_name"] != "北京主控机" || !strings.Contains(payload["markdown"].(string), "北京主控机 (local)") {
		t.Fatalf("expected local Emit to use custom alias, got: %+v", payload)
	}

	// 3. ObserveNodeStatus offline & recovery must use custom node.Name, NEVER raw node.Hostname
	eng.ObserveNodeStatus(ctx, *agentNode, false)
	eng.ObserveNodeStatus(ctx, *agentNode, true)
	if len(mt.requests) != 4 {
		t.Fatalf("expected offline + recovery alerts (total 4 requests), got %d", len(mt.requests))
	}
	for _, idx := range []int{2, 3} {
		raw := string(mt.requests[idx].Body)
		if strings.Contains(raw, "ecs-hk-raw-host") {
			t.Fatalf("request %d leaked raw OS hostname instead of custom node name: %s", idx, raw)
		}
		if !strings.Contains(raw, "香港生产网关 (node-hk01)") {
			t.Fatalf("request %d missing custom node name in payload: %s", idx, raw)
		}
	}

	// 4. EvaluateResourceSample even when caller passes raw OS hostname still resolves custom node name from store
	eng.EvaluateResourceSample(ctx, "node-hk01", "ecs-hk-raw-host", 92.0, 40.0, 30.0)
	if len(mt.requests) != 5 {
		t.Fatalf("expected resource alert (total 5 requests), got %d", len(mt.requests))
	}
	resRaw := string(mt.requests[4].Body)
	if strings.Contains(resRaw, "ecs-hk-raw-host") || !strings.Contains(resRaw, "香港生产网关 (node-hk01)") {
		t.Fatalf("expected resource alert to resolve custom node name, got: %s", resRaw)
	}

	// 5. Custom template using {{.NodeName}} works cleanly
	if err := ValidateTextTemplate("节点={{.NodeName}} / {{NodeName}}"); err != nil {
		t.Fatalf("expected {{.NodeName}} template variable to be valid, got: %v", err)
	}
}
