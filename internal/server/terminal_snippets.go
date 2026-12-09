package server

import (
	"context"
	"crypto/rand"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"net/http"
	"strings"

	"github.com/NotPeppa/ZeroPanel/internal/ipc"
)

const (
	terminalSnippetsSettingKey = "terminal_snippets_json"
	maxTerminalSnippetsCount   = 200
	maxTerminalSnippetsPayload = 256 * 1024
)

type TerminalSnippet struct {
	ID          string `json:"id"`
	Title       string `json:"title"`
	Category    string `json:"category"`
	Command     string `json:"command"`
	Description string `json:"description,omitempty"`
	AutoEnter   bool   `json:"auto_enter"`
}

func defaultTerminalSnippets() []TerminalSnippet {
	return []TerminalSnippet{
		{
			ID:          "preset-sys-overview",
			Title:       "系统负载与内存磁盘概览",
			Category:    "系统排查",
			Command:     "uptime && echo '---' && free -h && echo '---' && df -hT /",
			Description: "一键查看系统运行时间、平均负载、内存/Swap 与根分区使用率",
			AutoEnter:   true,
		},
		{
			ID:          "preset-sys-topcpu",
			Title:       "CPU 高占用进程 Top 15",
			Category:    "系统排查",
			Command:     "ps aux --sort=-%cpu | head -n 16",
			Description: "按 CPU 占用降序列出前 15 个进程",
			AutoEnter:   true,
		},
		{
			ID:          "preset-sys-diskdu",
			Title:       "根目录大目录占用排查",
			Category:    "系统排查",
			Command:     "du -xhd 1 / 2>/dev/null | sort -hr | head -n 15",
			Description: "快速定位根分区下体积最大的顶层目录",
			AutoEnter:   true,
		},
		{
			ID:          "preset-sys-top",
			Title:       "实时进程监控 (top)",
			Category:    "系统排查",
			Command:     "top",
			Description: "进入交互式 top 视图（按 q 或工具栏 Ctrl+C 退出）",
			AutoEnter:   true,
		},
		{
			ID:          "preset-net-ports",
			Title:       "查看所有监听端口与进程",
			Category:    "网络与端口",
			Command:     "ss -tulnp",
			Description: "显示当前 TCP/UDP 监听端口及对应 PID/程序名",
			AutoEnter:   true,
		},
		{
			ID:          "preset-net-pubip",
			Title:       "查询本机公网出口 IP",
			Category:    "网络与端口",
			Command:     "curl -4s --max-time 5 ip.sb || curl -4s --max-time 5 ifconfig.me; echo",
			Description: "探测当前主机对外访问的 IPv4 出口地址",
			AutoEnter:   true,
		},
		{
			ID:          "preset-net-conn",
			Title:       "TCP 连接状态统计",
			Category:    "网络与端口",
			Command:     "ss -s",
			Description: "汇总 ESTABLISHED / TIME-WAIT 等套接字统计",
			AutoEnter:   true,
		},
		{
			ID:          "preset-net-ping",
			Title:       "Ping 测试目标连通性",
			Category:    "网络与端口",
			Command:     "ping -c 4 ",
			Description: "填入终端后补充目标域名或 IP 回车执行",
			AutoEnter:   false,
		},
		{
			ID:          "preset-svc-errlog",
			Title:       "最近 30 条系统错误日志",
			Category:    "服务与日志",
			Command:     "journalctl -p err -n 30 --no-pager",
			Description: "筛查 systemd journal 中最近的错误级别日志",
			AutoEnter:   true,
		},
		{
			ID:          "preset-svc-running",
			Title:       "查看运行中的系统服务",
			Category:    "服务与日志",
			Command:     "systemctl list-units --type=service --state=running --no-pager",
			Description: "列出当前处于 running 状态的所有 systemd 服务",
			AutoEnter:   true,
		},
		{
			ID:          "preset-svc-sshlast",
			Title:       "最近 SSH 登录记录排查",
			Category:    "服务与日志",
			Command:     "last -n 12",
			Description: "核查近期成功登录系统的账户与来源 IP",
			AutoEnter:   true,
		},
		{
			ID:          "preset-svc-status",
			Title:       "查看指定服务状态",
			Category:    "服务与日志",
			Command:     "systemctl status ",
			Description: "填入后输入服务名（如 nginx / caddy / zeropanel）回车",
			AutoEnter:   false,
		},
		{
			ID:          "preset-docker-ps",
			Title:       "Docker 运行中容器列表",
			Category:    "Docker 容器",
			Command:     "docker ps --format \"table {{.Names}}\\t{{.Status}}\\t{{.Ports}}\"",
			Description: "简洁表格展示活跃容器名称、健康状态与端口映射",
			AutoEnter:   true,
		},
		{
			ID:          "preset-docker-stats",
			Title:       "Docker 容器资源快照",
			Category:    "Docker 容器",
			Command:     "docker stats --no-stream",
			Description: "采集各容器当前 CPU、内存与网络 IO 快照",
			AutoEnter:   true,
		},
		{
			ID:          "preset-docker-df",
			Title:       "Docker 镜像与卷空间占用",
			Category:    "Docker 容器",
			Command:     "docker system df",
			Description: "检查镜像、容器、数据卷与构建缓存磁盘占用",
			AutoEnter:   true,
		},
		{
			ID:          "preset-docker-logs",
			Title:       "查看容器实时日志",
			Category:    "Docker 容器",
			Command:     "docker logs -f --tail 100 ",
			Description: "填入后补充容器名称或 ID 回车追踪日志",
			AutoEnter:   false,
		},
	}
}

func (s *CoreServer) loadTerminalSnippets(ctx context.Context) ([]TerminalSnippet, bool) {
	if s.opts.Store == nil {
		return defaultTerminalSnippets(), false
	}
	raw, err := s.opts.Store.GetSetting(ctx, terminalSnippetsSettingKey)
	if err != nil || strings.TrimSpace(raw) == "" {
		return defaultTerminalSnippets(), false
	}
	var items []TerminalSnippet
	if err := json.Unmarshal([]byte(raw), &items); err != nil {
		return defaultTerminalSnippets(), false
	}
	if items == nil {
		items = []TerminalSnippet{}
	}
	return items, true
}

func sanitizeTerminalSnippets(in []TerminalSnippet) ([]TerminalSnippet, error) {
	if len(in) > maxTerminalSnippetsCount {
		return nil, fmt.Errorf("命令片段数量不能超过 %d 条", maxTerminalSnippetsCount)
	}
	out := make([]TerminalSnippet, 0, len(in))
	seenIDs := make(map[string]bool, len(in))

	for i, item := range in {
		title := strings.TrimSpace(item.Title)
		// Preserve trailing space on parameterized commands (e.g. `ping -c 4 `) while trimming leading newlines/CR
		cmd := strings.ReplaceAll(item.Command, "\r\n", "\n")
		cmd = strings.Trim(cmd, "\r\n")
		if title == "" {
			return nil, fmt.Errorf("第 %d 条命令片段标题不能为空", i+1)
		}
		if strings.TrimSpace(cmd) == "" {
			return nil, fmt.Errorf("命令片段「%s」的命令内容不能为空", title)
		}
		if len([]rune(title)) > 80 {
			title = string([]rune(title)[:80])
		}
		cat := strings.TrimSpace(item.Category)
		if cat == "" {
			cat = "自定义"
		}
		if len([]rune(cat)) > 32 {
			cat = string([]rune(cat)[:32])
		}
		desc := strings.TrimSpace(item.Description)
		if len([]rune(desc)) > 200 {
			desc = string([]rune(desc)[:200])
		}
		id := strings.TrimSpace(item.ID)
		if id == "" || seenIDs[id] {
			id = generateSnippetID()
		}
		seenIDs[id] = true

		out = append(out, TerminalSnippet{
			ID:          id,
			Title:       title,
			Category:    cat,
			Command:     cmd,
			Description: desc,
			AutoEnter:   item.AutoEnter,
		})
	}
	return out, nil
}

func generateSnippetID() string {
	var b [6]byte
	_, _ = rand.Read(b[:])
	return "snip-" + hex.EncodeToString(b[:])
}

func (s *CoreServer) handleGetTerminalSnippets(w http.ResponseWriter, r *http.Request) {
	items, customized := s.loadTerminalSnippets(r.Context())
	WriteJSON(w, http.StatusOK, map[string]any{
		"items":      items,
		"customized": customized,
	})
}

func (s *CoreServer) handleSaveTerminalSnippets(w http.ResponseWriter, r *http.Request) {
	if s.opts.Store == nil {
		WriteError(w, http.StatusServiceUnavailable, "STORE_UNAVAILABLE", "存储未就绪", nil)
		return
	}
	var req struct {
		Items []TerminalSnippet `json:"items"`
	}
	dec := json.NewDecoder(http.MaxBytesReader(w, r.Body, maxTerminalSnippetsPayload))
	if err := dec.Decode(&req); err != nil {
		WriteError(w, http.StatusBadRequest, "INVALID_JSON", "请求数据格式无效: "+err.Error(), nil)
		return
	}

	cleaned, err := sanitizeTerminalSnippets(req.Items)
	if err != nil {
		WriteError(w, http.StatusBadRequest, "VALIDATION_FAILED", err.Error(), nil)
		return
	}

	rawBytes, err := json.Marshal(cleaned)
	if err != nil {
		WriteError(w, http.StatusInternalServerError, "ENCODE_ERROR", err.Error(), nil)
		return
	}
	if err := s.opts.Store.SetSetting(r.Context(), terminalSnippetsSettingKey, string(rawBytes)); err != nil {
		WriteError(w, http.StatusInternalServerError, "DB_ERROR", err.Error(), nil)
		return
	}

	actor, ip := "admin", clientIPFromHeader(r)
	if claims, ok := ipc.ClaimsFromContext(r.Context()); ok && claims.Username != "" {
		actor = claims.Username
		if claims.ClientIP != "" {
			ip = claims.ClientIP
		}
	}
	_ = s.opts.Store.WriteAudit(r.Context(), actor, ip, "terminal.snippets.save", "terminal", "success",
		fmt.Sprintf("count=%d", len(cleaned)))

	WriteJSON(w, http.StatusOK, map[string]any{
		"items":      cleaned,
		"customized": true,
	})
}

func (s *CoreServer) handleResetTerminalSnippets(w http.ResponseWriter, r *http.Request) {
	if s.opts.Store == nil {
		WriteError(w, http.StatusServiceUnavailable, "STORE_UNAVAILABLE", "存储未就绪", nil)
		return
	}
	var req struct {
		Mode string `json:"mode"` // "merge" (default: restore missing built-ins while keeping custom items) | "replace"
	}
	_ = json.NewDecoder(http.MaxBytesReader(w, r.Body, 4096)).Decode(&req)

	defaults := defaultTerminalSnippets()
	var next []TerminalSnippet
	if strings.EqualFold(strings.TrimSpace(req.Mode), "replace") {
		next = defaults
	} else {
		existing, _ := s.loadTerminalSnippets(r.Context())
		existingCmds := make(map[string]bool, len(existing))
		existingIDs := make(map[string]bool, len(existing))
		for _, it := range existing {
			existingIDs[it.ID] = true
			existingCmds[strings.TrimSpace(it.Command)] = true
		}
		next = append(next, existing...)
		for _, def := range defaults {
			if !existingIDs[def.ID] && !existingCmds[strings.TrimSpace(def.Command)] {
				next = append(next, def)
			}
		}
	}

	rawBytes, _ := json.Marshal(next)
	if err := s.opts.Store.SetSetting(r.Context(), terminalSnippetsSettingKey, string(rawBytes)); err != nil {
		WriteError(w, http.StatusInternalServerError, "DB_ERROR", err.Error(), nil)
		return
	}

	WriteJSON(w, http.StatusOK, map[string]any{
		"items":      next,
		"customized": true,
	})
}
