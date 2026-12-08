package notify

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"regexp"
	"strings"
	"text/template"
	"time"
)

const (
	DefaultTitleTemplate    = "[ZeroPanel] {{.Title}}"
	DefaultMarkdownTemplate = "### {{.Badge}} {{.Title}}\n\n- **节点**: {{.NodeDisplay}}\n- **分类**: {{.CategoryLabel}}\n- **时间**: {{.Time}}\n\n{{.Body}}"
	DefaultPlainTemplate    = "{{.Badge}} {{.Title}}\n节点: {{.NodeDisplay}}\n分类: {{.CategoryLabel}}\n时间: {{.Time}}\n\n{{.Body}}"
)

// FormatTemplates holds global fallback templates from AlertPolicy; individual channels may override via cfg["title_template"] / cfg["body_template"].
type FormatTemplates struct {
	TitleTemplate    string `json:"title_template"`
	MarkdownTemplate string `json:"markdown_template"`
	PlainTemplate    string `json:"plain_template"`
}

func DefaultFormatTemplates() FormatTemplates {
	return FormatTemplates{
		TitleTemplate:    DefaultTitleTemplate,
		MarkdownTemplate: DefaultMarkdownTemplate,
		PlainTemplate:    DefaultPlainTemplate,
	}
}

type TemplateVars struct {
	Badge         string
	Emoji         string
	Severity      string
	SeverityLabel string
	Category      string
	CategoryLabel string
	NodeID        string
	NodeName      string
	Hostname      string
	NodeDisplay   string
	Title         string
	Body          string
	EventKey      string
	Time          string
	Timestamp     int64
}

type WebhookJSONVars struct {
	TemplateVars
	RenderedTitle string
	Markdown      string
	Plain         string
}

type RenderedMessage struct {
	Title       string
	Markdown    string
	Plain       string
	WebhookJSON []byte
}

var bareVarRe = regexp.MustCompile(`\{\{\s*(Badge|Emoji|Severity|SeverityLabel|Category|CategoryLabel|NodeID|NodeName|Hostname|NodeDisplay|Title|Body|EventKey|Time|Timestamp|RenderedTitle|Markdown|Plain)\s*\}\}`)

// normalizeTemplateShorthand allows users to write either {{.Title}} or {{Title}} interchangeably.
func normalizeTemplateShorthand(tmplStr string) string {
	return bareVarRe.ReplaceAllString(tmplStr, "{{.$1}}")
}

func severityEmoji(sev string) string {
	switch sev {
	case "critical":
		return "🚨"
	case "warning":
		return "⚠️"
	case "recovery":
		return "✅"
	default:
		return "ℹ️"
	}
}

func severityText(sev string) string {
	switch sev {
	case "critical":
		return "严重告警"
	case "warning":
		return "异常告警"
	case "recovery":
		return "故障恢复"
	default:
		return "系统通知"
	}
}

func BuildTemplateVars(msg Message) TemplateVars {
	ts := msg.Timestamp
	if ts.IsZero() {
		ts = time.Now()
	}
	nodeID := strings.TrimSpace(msg.NodeID)
	if nodeID == "" {
		nodeID = "local"
	}
	nodeName := strings.TrimSpace(msg.NodeName)
	if nodeName == "" {
		nodeName = strings.TrimSpace(msg.Hostname)
	}
	nodeDisp := nodeID
	if nodeName != "" && nodeName != nodeID {
		nodeDisp = fmt.Sprintf("%s (%s)", nodeName, nodeID)
	}
	resolvedName := defaultStr(nodeName, nodeID)
	return TemplateVars{
		Badge:         severityBadge(msg.Severity),
		Emoji:         severityEmoji(msg.Severity),
		Severity:      defaultStr(msg.Severity, "info"),
		SeverityLabel: severityText(msg.Severity),
		Category:      msg.Category,
		CategoryLabel: categoryLabel(msg.Category),
		NodeID:        nodeID,
		NodeName:      resolvedName,
		Hostname:      resolvedName,
		NodeDisplay:   nodeDisp,
		Title:         msg.Title,
		Body:          msg.Body,
		EventKey:      msg.EventKey,
		Time:          ts.Local().Format("2006-01-02 15:04:05"),
		Timestamp:     ts.Unix(),
	}
}

func SamplePreviewMessage() Message {
	return Message{
		EventKey:  "resource.cpu.node-hk01",
		Category:  "resource",
		Severity:  "warning",
		NodeID:    "node-hk01",
		NodeName:  "香港边缘节点",
		Hostname:  "香港边缘节点",
		Title:     "CPU 使用率持续过高 (92.4%)",
		Body:      "节点 CPU 使用率已连续 3 分钟达到 92.4%（告警阈值 85%），请检查异常高负载进程。",
		Timestamp: time.Now(),
	}
}

func executeTextTemplate(tmplStr string, data any) (string, error) {
	normalized := normalizeTemplateShorthand(tmplStr)
	tpl, err := template.New("notify").Option("missingkey=error").Parse(normalized)
	if err != nil {
		return "", fmt.Errorf("模板语法错误: %w", err)
	}
	var buf bytes.Buffer
	if err := tpl.Execute(&buf, data); err != nil {
		return "", fmt.Errorf("模板变量渲染失败: %w", err)
	}
	return buf.String(), nil
}

// ValidateTextTemplate checks syntax and field names against a sample Message.
func ValidateTextTemplate(tmplStr string) error {
	if strings.TrimSpace(tmplStr) == "" {
		return nil
	}
	_, err := executeTextTemplate(tmplStr, BuildTemplateVars(SamplePreviewMessage()))
	return err
}

// ValidateWebhookJSONTemplate checks both template syntax and resulting JSON validity (even with quotes & newlines in Body).
func ValidateWebhookJSONTemplate(tmplStr string) error {
	if strings.TrimSpace(tmplStr) == "" {
		return nil
	}
	tricky := SamplePreviewMessage()
	tricky.Body = "进程 \"java\" 占用过高\n详情行 2: path=C:\\temp"
	rendered := RenderForChannel(tricky, DefaultFormatTemplates(), map[string]string{
		"webhook_body_template": tmplStr,
	})
	if len(rendered.WebhookJSON) == 0 || !json.Valid(rendered.WebhookJSON) {
		return errors.New("自定义 Webhook JSON 模板渲染结果不是合法的 JSON 格式，请检查引号与逗号")
	}
	// Ensure actual template execution succeeded without falling back
	_, err := renderWebhookJSON(tmplStr, BuildTemplateVars(tricky), rendered.Title, rendered.Markdown, rendered.Plain)
	return err
}

// RenderForChannel computes Title, Markdown, Plain, and optional custom WebhookJSON using channel overrides -> global templates -> built-in defaults.
func RenderForChannel(msg Message, globalFmt FormatTemplates, chCfg map[string]string) RenderedMessage {
	vars := BuildTemplateVars(msg)

	titleTmpl := strings.TrimSpace(chCfg["title_template"])
	if titleTmpl == "" {
		titleTmpl = strings.TrimSpace(globalFmt.TitleTemplate)
	}
	if titleTmpl == "" {
		titleTmpl = DefaultTitleTemplate
	}

	mdTmpl := strings.TrimSpace(chCfg["body_template"])
	if mdTmpl == "" {
		mdTmpl = strings.TrimSpace(globalFmt.MarkdownTemplate)
	}
	if mdTmpl == "" {
		mdTmpl = DefaultMarkdownTemplate
	}

	plainTmpl := strings.TrimSpace(chCfg["body_template"])
	if plainTmpl == "" {
		plainTmpl = strings.TrimSpace(globalFmt.PlainTemplate)
	}
	if plainTmpl == "" {
		plainTmpl = DefaultPlainTemplate
	}

	titleOut, err := executeTextTemplate(titleTmpl, vars)
	if err != nil || strings.TrimSpace(titleOut) == "" {
		titleOut = "[ZeroPanel] " + msg.Title
	}

	mdOut, err := executeTextTemplate(mdTmpl, vars)
	if err != nil || strings.TrimSpace(mdOut) == "" {
		mdOut = formatMarkdownMessage(msg)
	}

	plainOut, err := executeTextTemplate(plainTmpl, vars)
	if err != nil || strings.TrimSpace(plainOut) == "" {
		plainOut = formatPlainMessage(msg)
	}

	var webhookBytes []byte
	if whTmpl := strings.TrimSpace(chCfg["webhook_body_template"]); whTmpl != "" {
		if b, err := renderWebhookJSON(whTmpl, vars, titleOut, mdOut, plainOut); err == nil {
			webhookBytes = b
		}
	}

	return RenderedMessage{
		Title:       titleOut,
		Markdown:    mdOut,
		Plain:       plainOut,
		WebhookJSON: webhookBytes,
	}
}

func renderWebhookJSON(tmplStr string, vars TemplateVars, renderedTitle, mdOut, plainOut string) ([]byte, error) {
	escaped := WebhookJSONVars{
		TemplateVars: TemplateVars{
			Badge:         jsonEscapeInner(vars.Badge),
			Emoji:         jsonEscapeInner(vars.Emoji),
			Severity:      jsonEscapeInner(vars.Severity),
			SeverityLabel: jsonEscapeInner(vars.SeverityLabel),
			Category:      jsonEscapeInner(vars.Category),
			CategoryLabel: jsonEscapeInner(vars.CategoryLabel),
			NodeID:        jsonEscapeInner(vars.NodeID),
			NodeName:      jsonEscapeInner(vars.NodeName),
			Hostname:      jsonEscapeInner(vars.Hostname),
			NodeDisplay:   jsonEscapeInner(vars.NodeDisplay),
			Title:         jsonEscapeInner(vars.Title),
			Body:          jsonEscapeInner(vars.Body),
			EventKey:      jsonEscapeInner(vars.EventKey),
			Time:          jsonEscapeInner(vars.Time),
			Timestamp:     vars.Timestamp,
		},
		RenderedTitle: jsonEscapeInner(renderedTitle),
		Markdown:      jsonEscapeInner(mdOut),
		Plain:         jsonEscapeInner(plainOut),
	}
	outStr, err := executeTextTemplate(tmplStr, escaped)
	if err != nil {
		return nil, err
	}
	raw := []byte(strings.TrimSpace(outStr))
	if !json.Valid(raw) {
		return nil, errors.New("自定义 Webhook 模板渲染后不是有效 JSON")
	}
	return raw, nil
}

func jsonEscapeInner(s string) string {
	b, err := json.Marshal(s)
	if err != nil || len(b) < 2 {
		return s
	}
	return string(b[1 : len(b)-1])
}
