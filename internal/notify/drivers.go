package notify

import (
	"bytes"
	"context"
	"crypto/hmac"
	"crypto/sha256"
	"crypto/tls"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/mail"
	"net/smtp"
	"net/url"
	"regexp"
	"strconv"
	"strings"
	"time"
)

var serverChan3Re = regexp.MustCompile(`^sctp(\d+)t`)

// SupportedChannelTypes enumerates all built-in zero-dependency notification drivers.
var SupportedChannelTypes = []string{
	"webhook",
	"feishu",
	"dingtalk",
	"wecom",
	"telegram",
	"wxpusher",
	"bark",
	"serverchan",
	"gotify",
	"smtp",
}

type Message struct {
	EventKey  string    `json:"event_key"`
	Category  string    `json:"category"` // resource | security | cert | cron | backup | cluster | test
	Severity  string    `json:"severity"` // info | warning | critical | recovery
	NodeID    string    `json:"node_id"`
	NodeName  string    `json:"node_name"`
	Hostname  string    `json:"hostname"`
	Title     string    `json:"title"`
	Body      string    `json:"body"`
	Timestamp time.Time `json:"timestamp"`
}

type Hooks struct {
	HTTPClient *http.Client
	SMTPFunc   func(ctx context.Context, cfg, secrets map[string]string, msg Message) error
}

func severityBadge(sev string) string {
	switch sev {
	case "critical":
		return "🚨 [严重告警]"
	case "warning":
		return "⚠️ [异常告警]"
	case "recovery":
		return "✅ [故障恢复]"
	default:
		return "ℹ️ [系统通知]"
	}
}

func messageNodeName(msg Message) string {
	if n := strings.TrimSpace(msg.NodeName); n != "" {
		return n
	}
	if h := strings.TrimSpace(msg.Hostname); h != "" {
		return h
	}
	return strings.TrimSpace(msg.NodeID)
}

func formatMarkdownMessage(msg Message) string {
	ts := msg.Timestamp
	if ts.IsZero() {
		ts = time.Now()
	}
	nodeID := strings.TrimSpace(msg.NodeID)
	if nodeID == "" {
		nodeID = "local"
	}
	nodeName := messageNodeName(msg)
	hostInfo := nodeID
	if nodeName != "" && nodeName != nodeID {
		hostInfo = fmt.Sprintf("%s (%s)", nodeName, nodeID)
	}
	return fmt.Sprintf("### %s %s\n\n- **节点**: %s\n- **分类**: %s\n- **时间**: %s\n\n%s",
		severityBadge(msg.Severity),
		msg.Title,
		hostInfo,
		categoryLabel(msg.Category),
		ts.Local().Format("2006-01-02 15:04:05"),
		msg.Body,
	)
}

func formatPlainMessage(msg Message) string {
	ts := msg.Timestamp
	if ts.IsZero() {
		ts = time.Now()
	}
	nodeID := strings.TrimSpace(msg.NodeID)
	if nodeID == "" {
		nodeID = "local"
	}
	nodeName := messageNodeName(msg)
	hostInfo := nodeID
	if nodeName != "" && nodeName != nodeID {
		hostInfo = fmt.Sprintf("%s (%s)", nodeName, nodeID)
	}
	return fmt.Sprintf("%s %s\n节点: %s\n分类: %s\n时间: %s\n\n%s",
		severityBadge(msg.Severity),
		msg.Title,
		hostInfo,
		categoryLabel(msg.Category),
		ts.Local().Format("2006-01-02 15:04:05"),
		msg.Body,
	)
}

func categoryLabel(cat string) string {
	switch cat {
	case "resource":
		return "资源阈值监控"
	case "security":
		return "面板安全审计"
	case "cert":
		return "SSL 证书管理"
	case "cron":
		return "系统计划任务"
	case "backup":
		return "面板备份生命周期"
	case "cluster":
		return "多机集群节点"
	case "test":
		return "渠道连通性测试"
	default:
		return cat
	}
}

// ValidateChannelConfig verifies required public & secret parameters before saving a channel.
func ValidateChannelConfig(chType string, cfg, secrets map[string]string) error {
	t := strings.ToLower(strings.TrimSpace(chType))
	switch t {
	case "webhook", "feishu", "dingtalk", "wecom":
		u := strings.TrimSpace(secrets["webhook_url"])
		if u == "" {
			return errors.New("请填写 Webhook 地址")
		}
		if err := validateHTTPURL(u); err != nil {
			return fmt.Errorf("Webhook 地址无效: %w", err)
		}
	case "telegram":
		if strings.TrimSpace(secrets["bot_token"]) == "" {
			return errors.New("请填写 Telegram Bot Token")
		}
		if strings.TrimSpace(cfg["chat_id"]) == "" {
			return errors.New("请填写 Telegram Chat ID")
		}
		if base := strings.TrimSpace(cfg["api_base"]); base != "" {
			if err := validateHTTPURL(base); err != nil {
				return fmt.Errorf("自定义 Telegram API 地址无效: %w", err)
			}
		}
	case "wxpusher":
		if strings.TrimSpace(secrets["app_token"]) == "" {
			return errors.New("请填写 WxPusher appToken (如 AT_xxx)")
		}
		uids := splitTokens(cfg["uids"])
		topics := splitInt64Tokens(cfg["topic_ids"])
		if len(uids) == 0 && len(topics) == 0 {
			return errors.New("WxPusher 至少需要填写一个接收人 UID (UID_xxx) 或主题 Topic ID")
		}
		if base := strings.TrimSpace(cfg["api_base"]); base != "" {
			if err := validateHTTPURL(base); err != nil {
				return fmt.Errorf("自定义 WxPusher API 地址无效: %w", err)
			}
		}
	case "bark":
		if strings.TrimSpace(secrets["device_key"]) == "" {
			return errors.New("请填写 Bark Device Key")
		}
		if srv := strings.TrimSpace(cfg["server_url"]); srv != "" {
			if err := validateHTTPURL(srv); err != nil {
				return fmt.Errorf("Bark 服务器地址无效: %w", err)
			}
		}
	case "serverchan":
		if strings.TrimSpace(secrets["sendkey"]) == "" {
			return errors.New("请填写 Server酱 SendKey")
		}
	case "gotify":
		srv := strings.TrimSpace(cfg["server_url"])
		if srv == "" {
			return errors.New("请填写 Gotify 服务地址")
		}
		if err := validateHTTPURL(srv); err != nil {
			return fmt.Errorf("Gotify 服务地址无效: %w", err)
		}
		if strings.TrimSpace(secrets["app_token"]) == "" {
			return errors.New("请填写 Gotify App Token")
		}
	case "smtp":
		if strings.TrimSpace(cfg["host"]) == "" {
			return errors.New("请填写 SMTP 服务器主机地址")
		}
		p, err := strconv.Atoi(strings.TrimSpace(defaultStr(cfg["port"], "465")))
		if err != nil || p < 1 || p > 65535 {
			return errors.New("SMTP 端口必须在 1-65535 之间")
		}
		if len(splitTokens(cfg["to"])) == 0 {
			return errors.New("请填写至少一个收件人邮箱")
		}
		fromAddr := strings.TrimSpace(defaultStr(cfg["from"], cfg["username"]))
		if fromAddr == "" {
			return errors.New("请填写发件人邮箱地址 (From)")
		}
	default:
		return fmt.Errorf("不支持的通知渠道类型 %q", chType)
	}
	if err := ValidateTextTemplate(cfg["title_template"]); err != nil {
		return fmt.Errorf("渠道标题模板无效: %w", err)
	}
	if err := ValidateTextTemplate(cfg["body_template"]); err != nil {
		return fmt.Errorf("渠道正文模板无效: %w", err)
	}
	if t == "webhook" {
		if err := ValidateWebhookJSONTemplate(cfg["webhook_body_template"]); err != nil {
			return err
		}
	}
	return nil
}

// SendChannel dispatches a single Message over the specified channel type using default global templates (plus any channel-level overrides in cfg).
func SendChannel(ctx context.Context, chType string, cfg, secrets map[string]string, msg Message, hooks Hooks) error {
	return SendChannelWithFormat(ctx, chType, cfg, secrets, msg, DefaultFormatTemplates(), hooks)
}

// SendChannelWithFormat dispatches a single Message applying channel overrides -> globalFmt -> built-in defaults.
func SendChannelWithFormat(ctx context.Context, chType string, cfg, secrets map[string]string, msg Message, globalFmt FormatTemplates, hooks Hooks) error {
	cli := hooks.HTTPClient
	if cli == nil {
		cli = &http.Client{Timeout: 12 * time.Second}
	}
	if msg.Timestamp.IsZero() {
		msg.Timestamp = time.Now()
	}
	rendered := RenderForChannel(msg, globalFmt, cfg)

	switch strings.ToLower(strings.TrimSpace(chType)) {
	case "webhook":
		return sendGenericWebhook(ctx, cli, cfg, secrets, msg, rendered)
	case "feishu":
		return sendFeishu(ctx, cli, secrets, msg, rendered)
	case "dingtalk":
		return sendDingTalk(ctx, cli, secrets, rendered)
	case "wecom":
		return sendWeCom(ctx, cli, secrets, rendered)
	case "telegram":
		return sendTelegram(ctx, cli, cfg, secrets, rendered)
	case "wxpusher":
		return sendWxPusher(ctx, cli, cfg, secrets, rendered)
	case "bark":
		return sendBark(ctx, cli, cfg, secrets, msg, rendered)
	case "serverchan":
		return sendServerChan(ctx, cli, cfg, secrets, rendered)
	case "gotify":
		return sendGotify(ctx, cli, cfg, secrets, msg, rendered)
	case "smtp":
		if hooks.SMTPFunc != nil {
			return hooks.SMTPFunc(ctx, cfg, secrets, msg)
		}
		return sendSMTP(ctx, cfg, secrets, msg, rendered)
	default:
		return fmt.Errorf("unsupported notification channel type %q", chType)
	}
}

func sendGenericWebhook(ctx context.Context, cli *http.Client, cfg, secrets map[string]string, msg Message, rendered RenderedMessage) error {
	endpoint := strings.TrimSpace(secrets["webhook_url"])
	var bodyBytes []byte
	if len(rendered.WebhookJSON) > 0 {
		bodyBytes = rendered.WebhookJSON
	} else {
		nodeName := messageNodeName(msg)
		payload := map[string]any{
			"event_key": msg.EventKey,
			"category":  msg.Category,
			"severity":  msg.Severity,
			"node_id":   msg.NodeID,
			"node_name": nodeName,
			"hostname":  nodeName,
			"title":     rendered.Title,
			"raw_title": msg.Title,
			"message":   rendered.Plain,
			"raw_body":  msg.Body,
			"markdown":  rendered.Markdown,
			"timestamp": msg.Timestamp.Unix(),
		}
		bodyBytes, _ = json.Marshal(payload)
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, endpoint, bytes.NewReader(bodyBytes))
	if err != nil {
		return err
	}
	req.Header.Set("Content-Type", "application/json; charset=utf-8")
	req.Header.Set("User-Agent", "ZeroPanel-Notify/1.0")

	if rawHdr := strings.TrimSpace(cfg["headers_json"]); rawHdr != "" {
		var customHdrs map[string]string
		if json.Unmarshal([]byte(rawHdr), &customHdrs) == nil {
			for k, v := range customHdrs {
				if strings.TrimSpace(k) != "" {
					req.Header.Set(strings.TrimSpace(k), v)
				}
			}
		}
	}

	if sec := strings.TrimSpace(secrets["secret"]); sec != "" {
		tsStr := strconv.FormatInt(msg.Timestamp.Unix(), 10)
		mac := hmac.New(sha256.New, []byte(sec))
		mac.Write([]byte(tsStr + "."))
		mac.Write(bodyBytes)
		req.Header.Set("X-ZeroPanel-Timestamp", tsStr)
		req.Header.Set("X-ZeroPanel-Signature", "sha256="+hex.EncodeToString(mac.Sum(nil)))
	}

	_, status, err := doJSONRequest(cli, req)
	if err != nil {
		return err
	}
	if status < 200 || status >= 300 {
		return fmt.Errorf("Webhook 返回 HTTP %d", status)
	}
	return nil
}

func sendFeishu(ctx context.Context, cli *http.Client, secrets map[string]string, msg Message, rendered RenderedMessage) error {
	endpoint := strings.TrimSpace(secrets["webhook_url"])
	tplColor := "blue"
	switch msg.Severity {
	case "critical":
		tplColor = "red"
	case "warning":
		tplColor = "orange"
	case "recovery":
		tplColor = "green"
	}

	payload := map[string]any{
		"msg_type": "interactive",
		"card": map[string]any{
			"header": map[string]any{
				"template": tplColor,
				"title": map[string]any{
					"tag":     "plain_text",
					"content": rendered.Title,
				},
			},
			"elements": []any{
				map[string]any{
					"tag":     "markdown",
					"content": rendered.Markdown,
				},
			},
		},
	}

	if sec := strings.TrimSpace(secrets["secret"]); sec != "" {
		ts := strconv.FormatInt(time.Now().Unix(), 10)
		// Feishu Custom Bot spec: key = timestamp + "\n" + secret, message = empty
		mac := hmac.New(sha256.New, []byte(ts+"\n"+sec))
		payload["timestamp"] = ts
		payload["sign"] = base64.StdEncoding.EncodeToString(mac.Sum(nil))
	}

	respBytes, status, err := postJSON(ctx, cli, endpoint, payload, nil)
	if err != nil {
		return err
	}
	if status < 200 || status >= 300 {
		return fmt.Errorf("飞书返回 HTTP %d", status)
	}
	var parsed struct {
		Code int    `json:"code"`
		Msg  string `json:"msg"`
	}
	if json.Unmarshal(respBytes, &parsed) == nil && parsed.Code != 0 {
		return fmt.Errorf("飞书接口报错 (code=%d): %s", parsed.Code, parsed.Msg)
	}
	return nil
}

func sendDingTalk(ctx context.Context, cli *http.Client, secrets map[string]string, rendered RenderedMessage) error {
	endpoint := strings.TrimSpace(secrets["webhook_url"])
	if sec := strings.TrimSpace(secrets["secret"]); sec != "" {
		tsMs := strconv.FormatInt(time.Now().UnixMilli(), 10)
		strToSign := tsMs + "\n" + sec
		mac := hmac.New(sha256.New, []byte(sec))
		mac.Write([]byte(strToSign))
		sign := url.QueryEscape(base64.StdEncoding.EncodeToString(mac.Sum(nil)))
		sep := "&"
		if !strings.Contains(endpoint, "?") {
			sep = "?"
		}
		endpoint = fmt.Sprintf("%s%stimestamp=%s&sign=%s", endpoint, sep, tsMs, sign)
	}

	payload := map[string]any{
		"msgtype": "markdown",
		"markdown": map[string]any{
			"title": rendered.Title,
			"text":  rendered.Markdown,
		},
	}
	respBytes, status, err := postJSON(ctx, cli, endpoint, payload, nil)
	if err != nil {
		return err
	}
	if status < 200 || status >= 300 {
		return fmt.Errorf("钉钉返回 HTTP %d", status)
	}
	var parsed struct {
		ErrCode int    `json:"errcode"`
		ErrMsg  string `json:"errmsg"`
	}
	if json.Unmarshal(respBytes, &parsed) == nil && parsed.ErrCode != 0 {
		return fmt.Errorf("钉钉接口报错 (errcode=%d): %s", parsed.ErrCode, parsed.ErrMsg)
	}
	return nil
}

func sendWeCom(ctx context.Context, cli *http.Client, secrets map[string]string, rendered RenderedMessage) error {
	endpoint := strings.TrimSpace(secrets["webhook_url"])
	payload := map[string]any{
		"msgtype": "markdown",
		"markdown": map[string]any{
			"content": rendered.Markdown,
		},
	}
	respBytes, status, err := postJSON(ctx, cli, endpoint, payload, nil)
	if err != nil {
		return err
	}
	if status < 200 || status >= 300 {
		return fmt.Errorf("企业微信返回 HTTP %d", status)
	}
	var parsed struct {
		ErrCode int    `json:"errcode"`
		ErrMsg  string `json:"errmsg"`
	}
	if json.Unmarshal(respBytes, &parsed) == nil && parsed.ErrCode != 0 {
		return fmt.Errorf("企业微信接口报错 (errcode=%d): %s", parsed.ErrCode, parsed.ErrMsg)
	}
	return nil
}

func sendTelegram(ctx context.Context, cli *http.Client, cfg, secrets map[string]string, rendered RenderedMessage) error {
	base := strings.TrimRight(defaultStr(cfg["api_base"], "https://api.telegram.org"), "/")
	token := strings.TrimSpace(secrets["bot_token"])
	endpoint := fmt.Sprintf("%s/bot%s/sendMessage", base, token)

	payload := map[string]any{
		"chat_id":                  strings.TrimSpace(cfg["chat_id"]),
		"text":                     rendered.Plain,
		"disable_web_page_preview": true,
	}
	if tid, err := strconv.Atoi(strings.TrimSpace(cfg["thread_id"])); err == nil && tid > 0 {
		payload["message_thread_id"] = tid
	}

	respBytes, status, err := postJSON(ctx, cli, endpoint, payload, nil)
	if err != nil {
		return err
	}
	var parsed struct {
		OK          bool   `json:"ok"`
		Description string `json:"description"`
	}
	if json.Unmarshal(respBytes, &parsed) == nil && !parsed.OK {
		return fmt.Errorf("Telegram 接口报错: %s", defaultStr(parsed.Description, fmt.Sprintf("HTTP %d", status)))
	}
	if status < 200 || status >= 300 {
		return fmt.Errorf("Telegram 返回 HTTP %d", status)
	}
	return nil
}

func sendWxPusher(ctx context.Context, cli *http.Client, cfg, secrets map[string]string, rendered RenderedMessage) error {
	base := strings.TrimRight(defaultStr(cfg["api_base"], "https://wxpusher.zjiecode.com"), "/")
	endpoint := base + "/api/send/message"

	summary := rendered.Title
	if runes := []rune(summary); len(runes) > 90 {
		summary = string(runes[:90]) + "..."
	}

	uids := splitTokens(cfg["uids"])
	topicIDs := splitInt64Tokens(cfg["topic_ids"])

	payload := map[string]any{
		"appToken":      strings.TrimSpace(secrets["app_token"]),
		"content":       rendered.Markdown,
		"summary":       summary,
		"contentType":   3, // 3 = Markdown
		"uids":          uids,
		"topicIds":      topicIDs,
		"verifyPayType": 0,
	}
	if jumpURL := strings.TrimSpace(cfg["url"]); jumpURL != "" {
		payload["url"] = jumpURL
	}

	respBytes, status, err := postJSON(ctx, cli, endpoint, payload, nil)
	if err != nil {
		return err
	}
	var parsed struct {
		Code    int    `json:"code"`
		Msg     string `json:"msg"`
		Success bool   `json:"success"`
	}
	if err := json.Unmarshal(respBytes, &parsed); err == nil && parsed.Code != 0 && parsed.Code != 1000 {
		return fmt.Errorf("WxPusher 接口报错 (code=%d): %s", parsed.Code, parsed.Msg)
	}
	if status < 200 || status >= 300 {
		return fmt.Errorf("WxPusher 返回 HTTP %d", status)
	}
	return nil
}

func sendBark(ctx context.Context, cli *http.Client, cfg, secrets map[string]string, msg Message, rendered RenderedMessage) error {
	srv := strings.TrimRight(defaultStr(cfg["server_url"], "https://api.day.app"), "/")
	endpoint := srv + "/push"
	level := "active"
	if msg.Severity == "critical" || msg.Severity == "warning" {
		level = "timeSensitive"
	}
	payload := map[string]any{
		"device_key": strings.TrimSpace(secrets["device_key"]),
		"title":      rendered.Title,
		"body":       rendered.Plain,
		"group":      defaultStr(cfg["group"], "ZeroPanel"),
		"level":      level,
	}
	if sound := strings.TrimSpace(cfg["sound"]); sound != "" {
		payload["sound"] = sound
	}

	respBytes, status, err := postJSON(ctx, cli, endpoint, payload, nil)
	if err != nil {
		return err
	}
	var parsed struct {
		Code    int    `json:"code"`
		Message string `json:"message"`
	}
	if json.Unmarshal(respBytes, &parsed) == nil && parsed.Code != 0 && parsed.Code != 200 {
		return fmt.Errorf("Bark 接口报错 (code=%d): %s", parsed.Code, parsed.Message)
	}
	if status < 200 || status >= 300 {
		return fmt.Errorf("Bark 返回 HTTP %d", status)
	}
	return nil
}

func sendServerChan(ctx context.Context, cli *http.Client, cfg, secrets map[string]string, rendered RenderedMessage) error {
	sendKey := strings.TrimSpace(secrets["sendkey"])
	endpoint := strings.TrimSpace(cfg["api_url"])
	if endpoint == "" {
		if m := serverChan3Re.FindStringSubmatch(strings.ToLower(sendKey)); len(m) == 2 {
			endpoint = fmt.Sprintf("https://%s.push.ft07.com/send/%s.send", m[1], url.PathEscape(sendKey))
		} else {
			endpoint = fmt.Sprintf("https://sctapi.ftqq.com/%s.send", url.PathEscape(sendKey))
		}
	}

	payload := map[string]any{
		"title": rendered.Title,
		"desp":  rendered.Markdown,
	}
	respBytes, status, err := postJSON(ctx, cli, endpoint, payload, nil)
	if err != nil {
		return err
	}
	var parsed struct {
		Code    int    `json:"code"`
		Message string `json:"message"`
	}
	if json.Unmarshal(respBytes, &parsed) == nil && parsed.Code != 0 {
		return fmt.Errorf("Server酱接口报错 (code=%d): %s", parsed.Code, parsed.Message)
	}
	if status < 200 || status >= 300 {
		return fmt.Errorf("Server酱返回 HTTP %d", status)
	}
	return nil
}

func sendGotify(ctx context.Context, cli *http.Client, cfg, secrets map[string]string, msg Message, rendered RenderedMessage) error {
	srv := strings.TrimRight(strings.TrimSpace(cfg["server_url"]), "/")
	endpoint := srv + "/message"
	prio := 5
	switch msg.Severity {
	case "critical":
		prio = 8
	case "warning":
		prio = 6
	case "recovery":
		prio = 4
	}
	payload := map[string]any{
		"title":    rendered.Title,
		"message":  rendered.Markdown,
		"priority": prio,
		"extras": map[string]any{
			"client::display": map[string]any{
				"contentType": "text/markdown",
			},
		},
	}
	headers := map[string]string{
		"X-Gotify-Key": strings.TrimSpace(secrets["app_token"]),
	}
	_, status, err := postJSON(ctx, cli, endpoint, payload, headers)
	if err != nil {
		return err
	}
	if status < 200 || status >= 300 {
		return fmt.Errorf("Gotify 返回 HTTP %d", status)
	}
	return nil
}

func sendSMTP(ctx context.Context, cfg, secrets map[string]string, msg Message, rendered RenderedMessage) error {
	host := strings.TrimSpace(cfg["host"])
	port := strings.TrimSpace(defaultStr(cfg["port"], "465"))
	addr := net.JoinHostPort(host, port)
	username := strings.TrimSpace(cfg["username"])
	password := secrets["password"]
	fromRaw := strings.TrimSpace(defaultStr(cfg["from"], username))
	recipients := splitTokens(cfg["to"])
	if len(recipients) == 0 {
		return errors.New("未配置收件人邮箱")
	}

	fromEnvelope := fromRaw
	if parsedFrom, err := mail.ParseAddress(fromRaw); err == nil && parsedFrom.Address != "" {
		fromEnvelope = parsedFrom.Address
	}

	tlsMode := strings.ToLower(strings.TrimSpace(cfg["tls_mode"]))
	if tlsMode == "" {
		if port == "465" {
			tlsMode = "ssl"
		} else {
			tlsMode = "starttls"
		}
	}

	dialer := &net.Dialer{Timeout: 10 * time.Second}
	tlsCfg := &tls.Config{
		ServerName: host,
		MinVersion: tls.VersionTLS12,
	}

	var client *smtp.Client
	if tlsMode == "ssl" {
		conn, err := tls.DialWithDialer(dialer, "tcp", addr, tlsCfg)
		if err != nil {
			return fmt.Errorf("SMTP SSL 连接失败: %w", err)
		}
		if deadline, ok := ctx.Deadline(); ok {
			_ = conn.SetDeadline(deadline)
		} else {
			_ = conn.SetDeadline(time.Now().Add(15 * time.Second))
		}
		c, err := smtp.NewClient(conn, host)
		if err != nil {
			_ = conn.Close()
			return err
		}
		client = c
	} else {
		conn, err := dialer.DialContext(ctx, "tcp", addr)
		if err != nil {
			return fmt.Errorf("SMTP 连接失败: %w", err)
		}
		if deadline, ok := ctx.Deadline(); ok {
			_ = conn.SetDeadline(deadline)
		} else {
			_ = conn.SetDeadline(time.Now().Add(15 * time.Second))
		}
		c, err := smtp.NewClient(conn, host)
		if err != nil {
			_ = conn.Close()
			return err
		}
		client = c
		if tlsMode == "starttls" {
			if ok, _ := client.Extension("STARTTLS"); ok {
				if err := client.StartTLS(tlsCfg); err != nil {
					_ = client.Close()
					return fmt.Errorf("SMTP STARTTLS 握手失败: %w", err)
				}
			}
		}
	}
	defer client.Close()

	if username != "" && password != "" {
		auth := smtp.PlainAuth("", username, password, host)
		if err := client.Auth(auth); err != nil {
			return fmt.Errorf("SMTP 认证失败: %w", err)
		}
	}
	if err := client.Mail(fromEnvelope); err != nil {
		return err
	}
	for _, rcpt := range recipients {
		rcptAddr := rcpt
		if p, err := mail.ParseAddress(rcpt); err == nil && p.Address != "" {
			rcptAddr = p.Address
		}
		if err := client.Rcpt(rcptAddr); err != nil {
			return fmt.Errorf("收件人 %s 被拒绝: %w", rcpt, err)
		}
	}

	wc, err := client.Data()
	if err != nil {
		return err
	}
	subject := rendered.Title
	encodedSubject := "=?UTF-8?B?" + base64.StdEncoding.EncodeToString([]byte(subject)) + "?="
	var rawMail bytes.Buffer
	fmt.Fprintf(&rawMail, "From: %s\r\n", sanitizeHeader(fromRaw))
	fmt.Fprintf(&rawMail, "To: %s\r\n", sanitizeHeader(strings.Join(recipients, ", ")))
	fmt.Fprintf(&rawMail, "Subject: %s\r\n", encodedSubject)
	fmt.Fprintf(&rawMail, "Date: %s\r\n", msg.Timestamp.Format(time.RFC1123Z))
	fmt.Fprintf(&rawMail, "MIME-Version: 1.0\r\n")
	fmt.Fprintf(&rawMail, "Content-Type: text/plain; charset=UTF-8\r\n")
	fmt.Fprintf(&rawMail, "Content-Transfer-Encoding: 8bit\r\n\r\n")
	rawMail.WriteString(rendered.Plain)
	rawMail.WriteString("\r\n")

	if _, err := wc.Write(rawMail.Bytes()); err != nil {
		_ = wc.Close()
		return err
	}
	if err := wc.Close(); err != nil {
		return err
	}
	_ = client.Quit()
	return nil
}

func postJSON(ctx context.Context, cli *http.Client, endpoint string, payload any, extraHeaders map[string]string) ([]byte, int, error) {
	bodyBytes, err := json.Marshal(payload)
	if err != nil {
		return nil, 0, err
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, endpoint, bytes.NewReader(bodyBytes))
	if err != nil {
		return nil, 0, err
	}
	req.Header.Set("Content-Type", "application/json; charset=utf-8")
	req.Header.Set("User-Agent", "ZeroPanel-Notify/1.0")
	for k, v := range extraHeaders {
		req.Header.Set(k, v)
	}
	return doJSONRequest(cli, req)
}

func doJSONRequest(cli *http.Client, req *http.Request) ([]byte, int, error) {
	resp, err := cli.Do(req)
	if err != nil {
		return nil, 0, err
	}
	defer resp.Body.Close()
	data, _ := io.ReadAll(io.LimitReader(resp.Body, 64*1024))
	return data, resp.StatusCode, nil
}

func validateHTTPURL(raw string) error {
	u, err := url.Parse(strings.TrimSpace(raw))
	if err != nil || (u.Scheme != "http" && u.Scheme != "https") || u.Host == "" {
		return errors.New("必须是有效的 http:// 或 https:// 地址")
	}
	return nil
}

func splitTokens(raw string) []string {
	var out []string
	seen := make(map[string]bool)
	for _, tok := range strings.FieldsFunc(raw, func(r rune) bool {
		return r == ',' || r == ';' || r == '\n' || r == '\r' || r == ' ' || r == '\t'
	}) {
		t := strings.TrimSpace(tok)
		if t != "" && !seen[t] {
			seen[t] = true
			out = append(out, t)
		}
	}
	return out
}

func splitInt64Tokens(raw string) []int64 {
	var out []int64
	seen := make(map[int64]bool)
	for _, s := range splitTokens(raw) {
		if v, err := strconv.ParseInt(s, 10, 64); err == nil && v > 0 && !seen[v] {
			seen[v] = true
			out = append(out, v)
		}
	}
	return out
}

func sanitizeHeader(s string) string {
	return strings.NewReplacer("\r", "", "\n", "").Replace(s)
}

func defaultStr(v, fallback string) string {
	if strings.TrimSpace(v) == "" {
		return fallback
	}
	return strings.TrimSpace(v)
}
