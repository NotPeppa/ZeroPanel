package netopt

import (
	"context"
	"encoding/json"
	"fmt"
	"net/http"
	"os"
	osexec "os/exec"
	"path/filepath"
	"regexp"
	"runtime"
	"slices"
	"strconv"
	"strings"
	"sync"

	"github.com/shirou/gopsutil/v4/host"
	"github.com/shirou/gopsutil/v4/mem"

	"github.com/NotPeppa/ZeroPanel/internal/config"
	"github.com/NotPeppa/ZeroPanel/internal/ipc"
	"github.com/NotPeppa/ZeroPanel/internal/store"
	"github.com/NotPeppa/ZeroPanel/internal/system"
)

const (
	settingEnabledKey  = "netopt_plugin_enabled"
	settingProfileKey  = "netopt_active_profile"
	settingOptionsKey  = "netopt_active_options_json"
	settingBaselineKey = "netopt_baseline_sysctl_json"

	sysctlDropInPath  = "/etc/sysctl.d/99-zeropanel-netopt.conf"
	modulesDropInPath = "/etc/modules-load.d/zeropanel-bbr.conf"
	limitsDropInPath  = "/etc/security/limits.d/99-zeropanel-nofile.conf"
)

type ApplyOptions struct {
	Profile          string `json:"profile"`            // bbr_standard | cross_border | high_concurrency | custom
	CongestionCtrl   string `json:"congestion_control"` // bbr | bbr2 | cubic | ...
	Qdisc            string `json:"qdisc"`              // fq | fq_codel | cake | fq_pie
	MaxBufferMB      int    `json:"max_buffer_mb"`      // 0 = auto by RAM, or 8 | 16 | 32 | 64
	FastOpen         int    `json:"fastopen"`           // 0 = off, 1 = client only (safe default), 3 = client+server
	EnableConntrack  bool   `json:"enable_conntrack"`   // tune nf_conntrack if module present
	EnableLimits     bool   `json:"enable_limits"`      // write limits.d soft=65535 hard=524288 + fs.file-max
	CustomOverrides  map[string]string `json:"custom_overrides,omitempty"`
}

type SysctlItemView struct {
	Key          string `json:"key"`
	Group        string `json:"group"`
	Label        string `json:"label"`
	Description  string `json:"description"`
	CurrentVal   string `json:"current_val"`
	TargetVal    string `json:"target_val"`
	BaselineVal  string `json:"baseline_val,omitempty"`
	Supported    bool   `json:"supported"`
	InSync       bool   `json:"in_sync"`
}

type ApplyItemResult struct {
	Key     string `json:"key"`
	Value   string `json:"value"`
	Status  string `json:"status"` // applied | skipped
	Message string `json:"message,omitempty"`
}

type SockStatSummary struct {
	Available   bool  `json:"available"`
	TCPInUse    int64 `json:"tcp_inuse"`
	TCPOrphan   int64 `json:"tcp_orphan"`
	TCPTimeWait int64 `json:"tcp_tw"`
	TCPAlloc    int64 `json:"tcp_alloc"`
	TCPMemMB    float64 `json:"tcp_mem_mb"`
}

type Module struct {
	plat  system.Platform
	cfg   *config.Config
	store *store.Store
	mu    sync.Mutex
}

func New(plat system.Platform, cfg *config.Config, st *store.Store) *Module {
	return &Module{
		plat:  plat,
		cfg:   cfg,
		store: st,
	}
}

func (m *Module) ID() string                                { return "netopt" }
func (m *Module) Name() string                              { return "BBR 与内核网络调优" }
func (m *Module) Available(p system.Platform) (bool, string) { return true, "" }
func (m *Module) Start(ctx context.Context) error           { return nil }
func (m *Module) Stop(ctx context.Context) error            { return nil }

func (m *Module) Register(mux *http.ServeMux) {
	mux.HandleFunc("GET /api/v1/nodes/{node}/netopt/status", m.handleStatus)
	mux.HandleFunc("POST /api/v1/nodes/{node}/netopt/install", m.handleInstall)
	mux.HandleFunc("DELETE /api/v1/nodes/{node}/netopt", m.handleUninstall)
	mux.HandleFunc("POST /api/v1/nodes/{node}/netopt/preview", m.handlePreview)
	mux.HandleFunc("POST /api/v1/nodes/{node}/netopt/apply", m.handleApply)
	mux.HandleFunc("POST /api/v1/nodes/{node}/netopt/rollback", m.handleRollback)
}

// IsInstalled checks whether the BBR & TCP Tuning plugin has been activated on this node (or has an active managed drop-in).
func IsInstalled(ctx context.Context, cfg *config.Config, st *store.Store) bool {
	if st != nil {
		if v, err := st.GetSetting(ctx, settingEnabledKey); err == nil && v == "1" {
			return true
		}
	}
	if _, err := os.Stat(managedSysctlPath(cfg)); err == nil {
		return true
	}
	return false
}

func managedSysctlPath(cfg *config.Config) string {
	if os.Geteuid() != 0 && cfg != nil && cfg.Paths.DataDir != "" {
		return filepath.Join(cfg.Paths.DataDir, "netopt", "99-zeropanel-netopt.conf")
	}
	return sysctlDropInPath
}

func managedModulesPath(cfg *config.Config) string {
	if os.Geteuid() != 0 && cfg != nil && cfg.Paths.DataDir != "" {
		return filepath.Join(cfg.Paths.DataDir, "netopt", "zeropanel-bbr.conf")
	}
	return modulesDropInPath
}

func managedLimitsPath(cfg *config.Config) string {
	if os.Geteuid() != 0 && cfg != nil && cfg.Paths.DataDir != "" {
		return filepath.Join(cfg.Paths.DataDir, "netopt", "99-zeropanel-nofile.conf")
	}
	return limitsDropInPath
}

// --- Sysctl Parameter Metadata Catalog ---

type paramMeta struct {
	Key         string
	Group       string
	Label       string
	Description string
}

var paramCatalog = []paramMeta{
	{
		Key:         "net.core.default_qdisc",
		Group:       "BBR 与队列调度",
		Label:       "默认包队列调度算法 (Qdisc)",
		Description: "BBR 算法依赖 fq (Fair Queue) 实现精确发包速率控制 (Pacing)，显著降低排队延迟与重传。",
	},
	{
		Key:         "net.ipv4.tcp_congestion_control",
		Group:       "BBR 与队列调度",
		Label:       "TCP 拥塞控制算法",
		Description: "BBR 基于实测瓶颈带宽与最小往返延迟建模，在高延迟/轻度丢包跨境链路上吞吐远优于传统 cubic。",
	},
	{
		Key:         "net.core.rmem_max",
		Group:       "套接字读写窗口 (BDP)",
		Label:       "单连接最大接收缓冲区上限 (Bytes)",
		Description: "按主机物理内存自适应匹配带宽时延积 (BDP)，避免硬编码过大吃光小内存机器 RAM。",
	},
	{
		Key:         "net.core.wmem_max",
		Group:       "套接字读写窗口 (BDP)",
		Label:       "单连接最大发送缓冲区上限 (Bytes)",
		Description: "决定高延迟跨洋链路上单条 TCP 连接可跑满的最大发送速率上限。",
	},
	{
		Key:         "net.ipv4.tcp_rmem",
		Group:       "套接字读写窗口 (BDP)",
		Label:       "TCP 接收窗口动态范围 (min default max)",
		Description: "仅作用于 TCP 接收缓冲区自动调优（单位为字节，不影响本地 Unix Socket 内存开销）。",
	},
	{
		Key:         "net.ipv4.tcp_wmem",
		Group:       "套接字读写窗口 (BDP)",
		Label:       "TCP 发送窗口动态范围 (min default max)",
		Description: "仅作用于 TCP 发送缓冲区自动调优（单位为字节；刻意保留内核原生 tcp_mem 页保护防 OOM）。",
	},
	{
		Key:         "net.core.somaxconn",
		Group:       "高并发连接队列",
		Label:       "已完成握手全连接队列上限",
		Description: "提升 Nginx / Caddy / 后端应用在突发流量洪峰下的 accept() 队列容量，防止连接溢出丢包。",
	},
	{
		Key:         "net.ipv4.tcp_max_syn_backlog",
		Group:       "高并发连接队列",
		Label:       "SYN 半连接等待队列上限",
		Description: "容纳更多并发握手中的客户端请求，配合 syncookies 抵御突发连接洪峰。",
	},
	{
		Key:         "net.core.netdev_max_backlog",
		Group:       "高并发连接队列",
		Label:       "网卡软中断接收队列上限",
		Description: "防止千兆/万兆网卡在突发包速率超过内核瞬时处理速度时在驱动层丢包。",
	},
	{
		Key:         "net.ipv4.ip_local_port_range",
		Group:       "端口保护与连接回收",
		Label:       "本地临时出站端口范围",
		Description: "从 10240 起步提供 5.5 万个并发出站端口，严格避开 3306/5432/6379/8080/9000/9800 等常用业务监听端口。",
	},
	{
		Key:         "net.ipv4.tcp_tw_reuse",
		Group:       "端口保护与连接回收",
		Label:       "TIME_WAIT 出站安全复用",
		Description: "在开启时间戳校验前提下，允许反向代理向后端安全复用处于 TIME_WAIT 的出站连接。",
	},
	{
		Key:         "net.ipv4.tcp_fin_timeout",
		Group:       "端口保护与连接回收",
		Label:       "FIN_WAIT_2 状态超时秒数",
		Description: "适度缩短半关闭连接滞留时间（默认 60s），加快异常断开客户端的套接字回收。",
	},
	{
		Key:         "net.ipv4.tcp_max_tw_buckets",
		Group:       "端口保护与连接回收",
		Label:       "TIME_WAIT 最大桶容量",
		Description: "按物理内存比例设定充足容量，避免过小（如 20000）引发反向代理 time wait bucket overflow 警告。",
	},
	{
		Key:         "net.ipv4.tcp_slow_start_after_idle",
		Group:       "传输层抗丢包与保活",
		Label:       "空闲后重置慢启动窗口",
		Description: "设为 0 关闭空闲后重新慢启动，显著提升 HTTP Keep-Alive、RPC 与反向隧道间歇传输响应速度。",
	},
	{
		Key:         "net.ipv4.tcp_mtu_probing",
		Group:       "传输层抗丢包与保活",
		Label:       "PMTUD 黑洞自动探测",
		Description: "当跨境路径存在 ICMP 过滤导致大包黑洞时，自动向下探测可用 MSS 避免连接卡死。",
	},
	{
		Key:         "net.ipv4.tcp_fastopen",
		Group:       "传输层抗丢包与保活",
		Label:       "TCP Fast Open (TFO)",
		Description: "0=关闭，1=仅客户端开启（跨境推荐，规避部分运营商丢弃入站 TFO SYN 包），3=客户端与服务端双开。",
	},
	{
		Key:         "net.ipv4.tcp_no_metrics_save",
		Group:       "传输层抗丢包与保活",
		Label:       "禁用路由历史拥塞缓存",
		Description: "防止跨境晚高峰偶发丢包将劣化 ssthresh 缓存至后续新连接。",
	},
	{
		Key:         "net.ipv4.tcp_syn_retries",
		Group:       "传输层抗丢包与保活",
		Label:       "出站 SYN 握手重试次数",
		Description: "温和收敛重试次数（5 次约 31s），兼顾晚高峰丢包链路重连成功率与故障快速返回。",
	},
	{
		Key:         "net.ipv4.tcp_synack_retries",
		Group:       "传输层抗丢包与保活",
		Label:       "入站 SYN-ACK 重试次数",
		Description: "减少半连接无效重传占用时间（4 次），同时保证高延迟弱网客户端正常完成握手。",
	},
	{
		Key:         "net.ipv4.tcp_keepalive_time",
		Group:       "传输层抗丢包与保活",
		Label:       "TCP 保活首次探测空闲时间 (秒)",
		Description: "从默认 7200s 调整至 300~600s，及时清理僵尸 NAT 断流连接且不产生高频心跳噪声。",
	},
	{
		Key:         "net.ipv4.tcp_keepalive_intvl",
		Group:       "传输层抗丢包与保活",
		Label:       "TCP 保活重试探测间隔 (秒)",
		Description: "未收到保活应答时的复测间隔秒数。",
	},
	{
		Key:         "net.ipv4.tcp_keepalive_probes",
		Group:       "传输层抗丢包与保活",
		Label:       "TCP 保活最大失败探测次数",
		Description: "连续未响应达到该次数后由内核通知上层回收死连接。",
	},
	{
		Key:         "net.ipv4.tcp_syncookies",
		Group:       "安全与资源上限",
		Label:       "SYN Cookie 洪泛保护",
		Description: "当半连接队列满时自动启用无状态 Cookie 验证，抵御 SYN Flood 攻击。",
	},
	{
		Key:         "net.ipv4.tcp_sack",
		Group:       "传输层抗丢包与保活",
		Label:       "选择性确认 (SACK)",
		Description: "在跨境多包丢失时仅重传缺失分段，大幅提升丢包恢复吞吐。",
	},
	{
		Key:         "net.ipv4.tcp_window_scaling",
		Group:       "套接字读写窗口 (BDP)",
		Label:       "TCP 大窗口缩放支持 (RFC 1323)",
		Description: "突破 64KB 传统 TCP 窗口限制，是大带宽高延迟链路跑满速率的前提。",
	},
	{
		Key:         "net.ipv4.tcp_timestamps",
		Group:       "传输层抗丢包与保活",
		Label:       "TCP 时间戳 (RTT 测量与 PAWS)",
		Description: "提供精确 RTT 采样与序列号回绕保护，并支撑 TIME_WAIT 安全复用。",
	},
	{
		Key:         "net.netfilter.nf_conntrack_max",
		Group:       "安全与资源上限",
		Label:       "状态防火墙连接追踪表上限",
		Description: "仅在加载 nf_conntrack 时生效；按物理内存分级设定（65536~524288），防止百万级硬编码耗尽小内存机器 Slab。",
	},
	{
		Key:         "net.netfilter.nf_conntrack_tcp_timeout_established",
		Group:       "安全与资源上限",
		Label:       "已建立连接追踪超时 (秒)",
		Description: "从默认 5 天 (432000s) 收敛至 3600s，防止僵尸记录长期占满状态跟踪表。",
	},
	{
		Key:         "fs.file-max",
		Group:       "安全与资源上限",
		Label:       "系统全局最大文件句柄数",
		Description: "保障高并发反向代理、数据库与容器节点不会遭遇全局句柄耗尽。",
	},
}

func findParamMeta(key string) paramMeta {
	for _, m := range paramCatalog {
		if m.Key == key {
			return m
		}
	}
	return paramMeta{
		Key:   key,
		Group: "自定义参数",
		Label: key,
	}
}

// --- RAM Tier & Profile Calculation ---

// DetectMemTier classifies physical memory into "low" (<=1600 MiB), "medium" (1.6-6 GiB), or "high" (>=6 GiB).
func DetectMemTier(memTotalBytes uint64) (tier string, autoBufferMB int) {
	const mib = 1024 * 1024
	const gib = 1024 * mib
	switch {
	case memTotalBytes > 0 && memTotalBytes <= 1600*mib:
		return "low", 16
	case memTotalBytes >= 6*gib:
		return "high", 64
	default:
		return "medium", 32
	}
}

var allowedKernelIdentRe = regexp.MustCompile(`^[a-z0-9_]{1,16}$`)

var allowedCongestionCtrls = map[string]bool{
	"bbr": true, "bbr2": true, "bbr3": true, "cubic": true, "reno": true,
	"vegas": true, "westwood": true, "hybla": true, "htcp": true,
	"bic": true, "yeah": true, "illinois": true, "scalable": true,
	"lp": true, "veno": true, "cdg": true, "dctcp": true,
}

var allowedQdiscs = map[string]bool{
	"fq": true, "fq_codel": true, "cake": true, "fq_pie": true,
	"pfifo_fast": true, "codel": true, "pie": true,
}

func NormalizeApplyOptions(in ApplyOptions, memTotalBytes uint64, availCC []string) ApplyOptions {
	out := in
	out.Profile = strings.ToLower(strings.TrimSpace(out.Profile))
	switch out.Profile {
	case "bbr_standard", "cross_border", "high_concurrency", "custom":
	default:
		out.Profile = "cross_border"
	}

	cc := strings.ToLower(strings.TrimSpace(out.CongestionCtrl))
	if cc == "" || !allowedKernelIdentRe.MatchString(cc) || (!allowedCongestionCtrls[cc] && !slices.Contains(availCC, cc)) {
		if len(availCC) == 0 || slices.Contains(availCC, "bbr") {
			out.CongestionCtrl = "bbr"
		} else {
			out.CongestionCtrl = availCC[0]
		}
	} else {
		out.CongestionCtrl = cc
	}

	qdisc := strings.ToLower(strings.TrimSpace(out.Qdisc))
	if !allowedKernelIdentRe.MatchString(qdisc) || !allowedQdiscs[qdisc] {
		out.Qdisc = "fq"
	} else {
		out.Qdisc = qdisc
	}
	if out.FastOpen != 0 && out.FastOpen != 1 && out.FastOpen != 3 {
		out.FastOpen = 1 // outbound-only safe default for cross-border ISP middleboxes
	}
	if out.MaxBufferMB != 0 && out.MaxBufferMB != 8 && out.MaxBufferMB != 16 && out.MaxBufferMB != 32 && out.MaxBufferMB != 64 {
		out.MaxBufferMB = 0
	}
	return out
}

// BuildTargetSysctlMap computes safe, hardware-adaptive sysctl key-values without any OOM tcp_mem overrides or dangerous 1024 ephemeral port collisions.
func BuildTargetSysctlMap(opt ApplyOptions, memTotalBytes uint64) ([]string, map[string]string) {
	tier, autoBufMB := DetectMemTier(memTotalBytes)
	bufMB := opt.MaxBufferMB
	if bufMB <= 0 {
		if opt.Profile == "bbr_standard" {
			// Conservative buffer ceiling for standard profile
			switch tier {
			case "low":
				bufMB = 8
			case "high":
				bufMB = 32
			default:
				bufMB = 16
			}
		} else {
			bufMB = autoBufMB
		}
	}
	maxBufBytes := bufMB * 1024 * 1024
	defRmem := 87380
	defWmem := 65536
	if tier == "high" && opt.Profile == "cross_border" {
		defRmem = 131072
		defWmem = 131072
	}

	kv := make(map[string]string)
	var keys []string
	set := func(k, v string) {
		if _, exists := kv[k]; !exists {
			keys = append(keys, k)
		}
		kv[k] = normalizeSysctlValue(v)
	}

	// Core BBR + Qdisc + BDP window scaling
	set("net.core.default_qdisc", opt.Qdisc)
	set("net.ipv4.tcp_congestion_control", opt.CongestionCtrl)
	set("net.core.rmem_max", strconv.Itoa(maxBufBytes))
	set("net.core.wmem_max", strconv.Itoa(maxBufBytes))
	set("net.ipv4.tcp_rmem", fmt.Sprintf("4096 %d %d", defRmem, maxBufBytes))
	set("net.ipv4.tcp_wmem", fmt.Sprintf("4096 %d %d", defWmem, maxBufBytes))
	set("net.ipv4.tcp_window_scaling", "1")
	set("net.ipv4.tcp_sack", "1")
	set("net.ipv4.tcp_timestamps", "1")
	set("net.ipv4.tcp_slow_start_after_idle", "0")
	set("net.ipv4.tcp_mtu_probing", "1")
	set("net.ipv4.tcp_syncookies", "1")

	switch opt.Profile {
	case "bbr_standard":
		somax := 4096
		if tier != "low" {
			somax = 8192
		}
		set("net.core.somaxconn", strconv.Itoa(somax))
		set("net.ipv4.tcp_max_syn_backlog", strconv.Itoa(somax))
		set("net.core.netdev_max_backlog", strconv.Itoa(somax))
		set("net.ipv4.tcp_fastopen", strconv.Itoa(opt.FastOpen))

	case "cross_border":
		somax := 4096
		backlog := 8192
		if tier != "low" {
			somax = 8192
			backlog = 16384
		}
		set("net.core.somaxconn", strconv.Itoa(somax))
		set("net.ipv4.tcp_max_syn_backlog", strconv.Itoa(somax))
		set("net.core.netdev_max_backlog", strconv.Itoa(backlog))
		set("net.ipv4.ip_local_port_range", "10240 65535")
		set("net.ipv4.tcp_tw_reuse", "1")
		set("net.ipv4.tcp_fin_timeout", "20")
		set("net.ipv4.tcp_fastopen", strconv.Itoa(opt.FastOpen))
		set("net.ipv4.tcp_no_metrics_save", "1")
		set("net.ipv4.tcp_syn_retries", "5")
		set("net.ipv4.tcp_synack_retries", "4")
		set("net.ipv4.tcp_keepalive_time", "300")
		set("net.ipv4.tcp_keepalive_intvl", "15")
		set("net.ipv4.tcp_keepalive_probes", "5")

	case "high_concurrency", "custom":
		somax := 4096
		backlog := 8192
		twBuckets := 32768
		switch tier {
		case "medium":
			somax = 16384
			backlog = 16384
			twBuckets = 131072
		case "high":
			somax = 32768
			backlog = 32768
			twBuckets = 262144
		}
		set("net.core.somaxconn", strconv.Itoa(somax))
		set("net.ipv4.tcp_max_syn_backlog", strconv.Itoa(somax))
		set("net.core.netdev_max_backlog", strconv.Itoa(backlog))
		set("net.ipv4.ip_local_port_range", "10240 65535")
		set("net.ipv4.tcp_tw_reuse", "1")
		set("net.ipv4.tcp_fin_timeout", "15")
		set("net.ipv4.tcp_max_tw_buckets", strconv.Itoa(twBuckets))
		set("net.ipv4.tcp_fastopen", strconv.Itoa(opt.FastOpen))
		set("net.ipv4.tcp_syn_retries", "5")
		set("net.ipv4.tcp_synack_retries", "3")
		set("net.ipv4.tcp_keepalive_time", "300")
		set("net.ipv4.tcp_keepalive_intvl", "15")
		set("net.ipv4.tcp_keepalive_probes", "5")
	}

	if opt.EnableConntrack {
		ctMax := 65536
		switch tier {
		case "medium":
			ctMax = 262144
		case "high":
			ctMax = 524288
		}
		set("net.netfilter.nf_conntrack_max", strconv.Itoa(ctMax))
		set("net.netfilter.nf_conntrack_tcp_timeout_established", "3600")
	}

	if opt.EnableLimits {
		fileMax := 524288
		if tier == "high" {
			fileMax = 1048576
		}
		set("fs.file-max", strconv.Itoa(fileMax))
	}

	for k, v := range opt.CustomOverrides {
		ck := strings.TrimSpace(k)
		cv := normalizeSysctlValue(v)
		if isSafeSysctlKey(ck) && cv != "" {
			set(ck, cv)
		}
	}

	return keys, kv
}

func isSafeSysctlKey(k string) bool {
	if k == "" || k == "net.ipv4.tcp_mem" {
		return false
	}
	for _, r := range k {
		if !((r >= 'a' && r <= 'z') || (r >= '0' && r <= '9') || r == '.' || r == '_' || r == '-') {
			return false
		}
	}
	return strings.HasPrefix(k, "net.") || k == "fs.file-max"
}

// normalizeSysctlValue collapses tabs/multiple spaces into a single space (preserving multi-value tuples like "4096 87380 33554432"!).
func normalizeSysctlValue(v string) string {
	return strings.Join(strings.Fields(strings.TrimSpace(v)), " ")
}

// --- Kernel Procfs Probe & Writer ---

func sysctlProcPath(key string) string {
	return "/proc/sys/" + strings.ReplaceAll(key, ".", "/")
}

func readSysctlLive(key string) (val string, supported bool) {
	if runtime.GOOS == "linux" {
		b, err := os.ReadFile(sysctlProcPath(key))
		if err == nil {
			return normalizeSysctlValue(string(b)), true
		}
		return "", false
	}
	// Non-Linux local dev fallback (e.g. macOS development preview)
	return "", false
}

func writeSysctlLive(key, value string) error {
	normVal := normalizeSysctlValue(value)
	if runtime.GOOS != "linux" {
		return fmt.Errorf("非 Linux 内核环境 (%s)，仅预览生成配置", runtime.GOOS)
	}
	procFile := sysctlProcPath(key)
	if _, err := os.Stat(procFile); err != nil {
		return fmt.Errorf("当前内核未暴露该参数或对应模块未加载")
	}
	if err := os.WriteFile(procFile, []byte(normVal+"\n"), 0o644); err == nil {
		return nil
	}
	// Fallback to sysctl binary passing key=value as a single argv token (preserving internal spaces!)
	out, err := osexec.Command("sysctl", "-w", key+"="+normVal).CombinedOutput()
	if err != nil {
		return fmt.Errorf("%s", strings.TrimSpace(string(out)))
	}
	return nil
}

func tryLoadKernelModules(cc, qdisc string) {
	if runtime.GOOS != "linux" || os.Geteuid() != 0 {
		return
	}
	mods := []string{"tcp_bbr"}
	if cc != "" && cc != "cubic" && cc != "reno" {
		mods = appendUniqueStr(mods, "tcp_"+cc)
	}
	if qdisc != "" && qdisc != "pfifo_fast" {
		mods = appendUniqueStr(mods, "sch_"+qdisc)
	} else {
		mods = appendUniqueStr(mods, "sch_fq")
	}
	for _, m := range mods {
		_ = osexec.Command("modprobe", m).Run()
	}
}

func probeHostCapabilities() (kernelVer string, bbrReady bool, virt string, memBytes uint64, availCC []string, curCC string, curQdisc string) {
	if vm, err := mem.VirtualMemory(); err == nil && vm != nil {
		memBytes = vm.Total
	}
	if hi, err := host.Info(); err == nil && hi != nil {
		kernelVer = hi.KernelVersion
		if hi.VirtualizationSystem != "" {
			virt = hi.VirtualizationSystem
		}
	}
	if virt == "" {
		if out, err := osexec.Command("systemd-detect-virt").Output(); err == nil {
			v := strings.TrimSpace(string(out))
			if v != "" && v != "none" {
				virt = v
			} else if v == "none" {
				virt = "physical"
			}
		}
	}
	if virt == "" {
		virt = "kvm"
	}

	bbrReady = checkKernelSupportsBBR(kernelVer)

	// Best-effort preload tcp_bbr & sch_fq on Linux root so tcp_available_congestion_control lists bbr
	tryLoadKernelModules("bbr", "fq")

	if rawAvail, ok := readSysctlLive("net.ipv4.tcp_available_congestion_control"); ok && rawAvail != "" {
		availCC = strings.Fields(rawAvail)
	}
	if len(availCC) == 0 {
		availCC = []string{"bbr", "cubic"}
	}
	curCC, _ = readSysctlLive("net.ipv4.tcp_congestion_control")
	curQdisc, _ = readSysctlLive("net.core.default_qdisc")
	return
}

func checkKernelSupportsBBR(kver string) bool {
	if runtime.GOOS != "linux" {
		return true
	}
	base := strings.Split(strings.TrimSpace(kver), "-")[0]
	parts := strings.Split(base, ".")
	if len(parts) < 2 {
		return true
	}
	maj, err1 := strconv.Atoi(parts[0])
	min, err2 := strconv.Atoi(parts[1])
	if err1 != nil || err2 != nil {
		return true
	}
	return maj > 4 || (maj == 4 && min >= 9)
}

func readSockStatSummary() SockStatSummary {
	var s SockStatSummary
	if runtime.GOOS != "linux" {
		return s
	}
	data, err := os.ReadFile("/proc/net/sockstat")
	if err != nil {
		return s
	}
	for _, ln := range strings.Split(string(data), "\n") {
		if !strings.HasPrefix(ln, "TCP:") {
			continue
		}
		s.Available = true
		fields := strings.Fields(strings.TrimPrefix(ln, "TCP:"))
		for i := 0; i+1 < len(fields); i += 2 {
			v, _ := strconv.ParseInt(fields[i+1], 10, 64)
			switch fields[i] {
			case "inuse":
				s.TCPInUse = v
			case "orphan":
				s.TCPOrphan = v
			case "tw":
				s.TCPTimeWait = v
			case "alloc":
				s.TCPAlloc = v
			case "mem":
				pageSize := int64(os.Getpagesize())
				if pageSize <= 0 {
					pageSize = 4096
				}
				s.TCPMemMB = float64(v*pageSize) / (1024.0 * 1024.0)
			}
		}
	}
	return s
}

// --- Baseline Snapshot & File Rendering ---

func (m *Module) ensureBaselineSavedLocked(ctx context.Context) map[string]string {
	baseline := make(map[string]string)
	if m.store != nil {
		if raw, err := m.store.GetSetting(ctx, settingBaselineKey); err == nil && strings.TrimSpace(raw) != "" {
			if json.Unmarshal([]byte(raw), &baseline) == nil && len(baseline) > 0 {
				return baseline
			}
		}
	}
	for _, pm := range paramCatalog {
		if cur, ok := readSysctlLive(pm.Key); ok {
			baseline[pm.Key] = cur
		}
	}
	if len(baseline) > 0 && m.store != nil {
		if b, err := json.Marshal(baseline); err == nil {
			_ = m.store.SetSetting(ctx, settingBaselineKey, string(b))
		}
	}
	return baseline
}

func (m *Module) loadSavedBaseline(ctx context.Context) map[string]string {
	out := make(map[string]string)
	if m.store == nil {
		return out
	}
	if raw, err := m.store.GetSetting(ctx, settingBaselineKey); err == nil && raw != "" {
		_ = json.Unmarshal([]byte(raw), &out)
	}
	return out
}

func (m *Module) loadSavedOptions(ctx context.Context, memBytes uint64, availCC []string) (ApplyOptions, string) {
	activeProfile := ""
	defOpt := ApplyOptions{
		Profile:         "cross_border",
		CongestionCtrl:  "bbr",
		Qdisc:           "fq",
		MaxBufferMB:     0,
		FastOpen:        1,
		EnableConntrack: false,
		EnableLimits:    true,
	}
	if m.store != nil {
		activeProfile, _ = m.store.GetSetting(ctx, settingProfileKey)
		if raw, err := m.store.GetSetting(ctx, settingOptionsKey); err == nil && strings.TrimSpace(raw) != "" {
			var parsed ApplyOptions
			if json.Unmarshal([]byte(raw), &parsed) == nil {
				return NormalizeApplyOptions(parsed, memBytes, availCC), activeProfile
			}
		}
	}
	return NormalizeApplyOptions(defOpt, memBytes, availCC), activeProfile
}

func buildSysctlFileContent(opt ApplyOptions, orderedKeys []string, kv map[string]string) string {
	var sb strings.Builder
	sb.WriteString("# Managed by ZeroPanel BBR & Kernel Network Optimizer\n")
	sb.WriteString(fmt.Sprintf("# Profile: %s\n\n", opt.Profile))
	for _, k := range orderedKeys {
		sb.WriteString(fmt.Sprintf("%s = %s\n", k, kv[k]))
	}
	return sb.String()
}

func buildParamComparison(orderedKeys []string, targetKV, baseline map[string]string) []SysctlItemView {
	items := make([]SysctlItemView, 0, len(orderedKeys))
	for _, k := range orderedKeys {
		meta := findParamMeta(k)
		curVal, sup := readSysctlLive(k)
		targetVal := targetKV[k]
		items = append(items, SysctlItemView{
			Key:         k,
			Group:       meta.Group,
			Label:       meta.Label,
			Description: meta.Description,
			CurrentVal:  curVal,
			TargetVal:   targetVal,
			BaselineVal: baseline[k],
			Supported:   sup || runtime.GOOS != "linux",
			InSync:      sup && curVal == targetVal,
		})
	}
	return items
}

// --- HTTP Handlers ---

func (m *Module) handleStatus(w http.ResponseWriter, r *http.Request) {
	ctx := r.Context()
	installed := IsInstalled(ctx, m.cfg, m.store)
	kver, bbrReady, virt, memBytes, availCC, curCC, curQdisc := probeHostCapabilities()
	memTier, autoBufMB := DetectMemTier(memBytes)

	savedOpt, activeProfile := m.loadSavedOptions(ctx, memBytes, availCC)
	baseline := m.loadSavedBaseline(ctx)
	orderedKeys, targetKV := BuildTargetSysctlMap(savedOpt, memBytes)
	items := buildParamComparison(orderedKeys, targetKV, baseline)

	bbrActive := strings.HasPrefix(strings.ToLower(curCC), "bbr")
	_, dropInExists := os.Stat(managedSysctlPath(m.cfg))

	writeJSON(w, http.StatusOK, map[string]any{
		"installed":        installed,
		"supported":        runtime.GOOS == "linux" || os.Geteuid() != 0,
		"os":               runtime.GOOS,
		"kernel_version":   kver,
		"kernel_bbr_ready": bbrReady,
		"virtualization":   virt,
		"mem_total_bytes":  memBytes,
		"mem_tier":         memTier,
		"auto_buffer_mb":   autoBufMB,
		"available_cc":     availCC,
		"available_qdiscs": []string{"fq", "fq_codel", "cake", "fq_pie", "pfifo_fast"},
		"current_cc":       curCC,
		"current_qdisc":    curQdisc,
		"bbr_active":       bbrActive,
		"config_persisted": dropInExists == nil,
		"config_path":      managedSysctlPath(m.cfg),
		"active_profile":   activeProfile,
		"has_baseline":     len(baseline) > 0,
		"options":          savedOpt,
		"items":            items,
		"sockstat":         readSockStatSummary(),
	})
}

func (m *Module) handlePreview(w http.ResponseWriter, r *http.Request) {
	ctx := r.Context()
	_, _, _, memBytes, availCC, _, _ := probeHostCapabilities()
	var req ApplyOptions
	if err := json.NewDecoder(http.MaxBytesReader(w, r.Body, 16384)).Decode(&req); err != nil {
		writeErr(w, http.StatusBadRequest, "INVALID_JSON", "请求参数格式无效", nil)
		return
	}
	opt := NormalizeApplyOptions(req, memBytes, availCC)
	orderedKeys, targetKV := BuildTargetSysctlMap(opt, memBytes)
	baseline := m.loadSavedBaseline(ctx)
	items := buildParamComparison(orderedKeys, targetKV, baseline)

	writeJSON(w, http.StatusOK, map[string]any{
		"options":     opt,
		"items":       items,
		"config_text": buildSysctlFileContent(opt, orderedKeys, targetKV),
	})
}

func (m *Module) handleInstall(w http.ResponseWriter, r *http.Request) {
	ctx := r.Context()
	m.mu.Lock()
	defer m.mu.Unlock()

	if m.store != nil {
		_ = m.store.SetSetting(ctx, settingEnabledKey, "1")
	}
	_ = m.ensureBaselineSavedLocked(ctx)

	actor, ip := actorFromRequest(r)
	if m.store != nil {
		_ = m.store.WriteAudit(ctx, actor, ip, "netopt.install", "netopt", "success", "")
	}
	writeJSON(w, http.StatusOK, map[string]any{"installed": true})
}

func (m *Module) handleApply(w http.ResponseWriter, r *http.Request) {
	ctx := r.Context()
	m.mu.Lock()
	defer m.mu.Unlock()

	_, bbrReady, _, memBytes, availCC, _, _ := probeHostCapabilities()
	if !bbrReady {
		writeErr(w, http.StatusBadRequest, "KERNEL_TOO_OLD", "当前 Linux 内核版本低于 4.9，不支持原生 BBR 拥塞控制", nil)
		return
	}

	var req ApplyOptions
	if err := json.NewDecoder(http.MaxBytesReader(w, r.Body, 32768)).Decode(&req); err != nil {
		writeErr(w, http.StatusBadRequest, "INVALID_JSON", "请求参数无效", nil)
		return
	}
	opt := NormalizeApplyOptions(req, memBytes, availCC)

	// Ensure factory baseline is captured BEFORE mutating any kernel parameters
	baseline := m.ensureBaselineSavedLocked(ctx)

	// Load requested CC & Qdisc kernel modules if compiled as =m
	tryLoadKernelModules(opt.CongestionCtrl, opt.Qdisc)

	orderedKeys, targetKV := BuildTargetSysctlMap(opt, memBytes)

	// Persist sysctl drop-in file atomically
	confPath := managedSysctlPath(m.cfg)
	if err := os.MkdirAll(filepath.Dir(confPath), 0o755); err != nil {
		writeErr(w, http.StatusInternalServerError, "WRITE_CONF_FAILED", err.Error(), nil)
		return
	}
	confContent := buildSysctlFileContent(opt, orderedKeys, targetKV)
	if err := writeAtomicFile(confPath, []byte(confContent), 0o644); err != nil {
		writeErr(w, http.StatusInternalServerError, "WRITE_CONF_FAILED", fmt.Sprintf("写入 %s 失败: %v", confPath, err), nil)
		return
	}

	// Persist kernel modules autoload on boot
	if runtime.GOOS == "linux" {
		modPath := managedModulesPath(m.cfg)
		_ = os.MkdirAll(filepath.Dir(modPath), 0o755)
		var modLines []string
		if opt.CongestionCtrl != "" && opt.CongestionCtrl != "cubic" && opt.CongestionCtrl != "reno" && allowedKernelIdentRe.MatchString(opt.CongestionCtrl) {
			modLines = append(modLines, "tcp_"+opt.CongestionCtrl)
		}
		if opt.Qdisc != "" && opt.Qdisc != "pfifo_fast" && allowedKernelIdentRe.MatchString(opt.Qdisc) {
			modLines = append(modLines, "sch_"+opt.Qdisc)
		}
		if len(modLines) > 0 {
			_ = writeAtomicFile(modPath, []byte("# Managed by ZeroPanel\n"+strings.Join(modLines, "\n")+"\n"), 0o644)
		}
	}

	// Persist safe PAM limits drop-in (soft 65535 / hard 524288 so fork() never degrades!)
	if opt.EnableLimits {
		limPath := managedLimitsPath(m.cfg)
		_ = os.MkdirAll(filepath.Dir(limPath), 0o755)
		limBody := "# Managed by ZeroPanel Network Optimizer (safe soft nofile avoids slow subprocess fork)\n" +
			"* soft nofile 65535\n" +
			"* hard nofile 524288\n" +
			"root soft nofile 65535\n" +
			"root hard nofile 524288\n"
		_ = writeAtomicFile(limPath, []byte(limBody), 0o644)
	} else {
		_ = os.Remove(managedLimitsPath(m.cfg))
	}

	// Apply each parameter individually (container-tolerant, preserving multi-value spaces!)
	var results []ApplyItemResult
	appliedCnt := 0
	skippedCnt := 0
	for _, k := range orderedKeys {
		val := targetKV[k]
		if err := writeSysctlLive(k, val); err != nil {
			skippedCnt++
			results = append(results, ApplyItemResult{
				Key:     k,
				Value:   val,
				Status:  "skipped",
				Message: err.Error(),
			})
		} else {
			appliedCnt++
			results = append(results, ApplyItemResult{
				Key:    k,
				Value:  val,
				Status: "applied",
			})
		}
	}

	if m.store != nil {
		_ = m.store.SetSetting(ctx, settingEnabledKey, "1")
		_ = m.store.SetSetting(ctx, settingProfileKey, opt.Profile)
		if ob, err := json.Marshal(opt); err == nil {
			_ = m.store.SetSetting(ctx, settingOptionsKey, string(ob))
		}
		actor, ip := actorFromRequest(r)
		_ = m.store.WriteAudit(ctx, actor, ip, "netopt.apply", opt.Profile, "success",
			fmt.Sprintf("cc=%s qdisc=%s applied=%d skipped=%d", opt.CongestionCtrl, opt.Qdisc, appliedCnt, skippedCnt))
	}

	curCC, _ := readSysctlLive("net.ipv4.tcp_congestion_control")
	curQdisc, _ := readSysctlLive("net.core.default_qdisc")

	writeJSON(w, http.StatusOK, map[string]any{
		"applied_count": appliedCnt,
		"skipped_count": skippedCnt,
		"results":       results,
		"current_cc":    curCC,
		"current_qdisc": curQdisc,
		"items":         buildParamComparison(orderedKeys, targetKV, baseline),
	})
}

func (m *Module) rollbackLocked(ctx context.Context) (restored int) {
	_ = os.Remove(managedSysctlPath(m.cfg))
	_ = os.Remove(managedModulesPath(m.cfg))
	_ = os.Remove(managedLimitsPath(m.cfg))

	baseline := m.loadSavedBaseline(ctx)
	for k, v := range baseline {
		if isSafeSysctlKey(k) && v != "" {
			if writeSysctlLive(k, v) == nil {
				restored++
			}
		}
	}
	if m.store != nil {
		_ = m.store.SetSetting(ctx, settingProfileKey, "")
	}
	return restored
}

func (m *Module) handleRollback(w http.ResponseWriter, r *http.Request) {
	ctx := r.Context()
	m.mu.Lock()
	defer m.mu.Unlock()

	restored := m.rollbackLocked(ctx)
	actor, ip := actorFromRequest(r)
	if m.store != nil {
		_ = m.store.WriteAudit(ctx, actor, ip, "netopt.rollback", "sysctl", "success", fmt.Sprintf("restored=%d", restored))
	}
	writeJSON(w, http.StatusOK, map[string]any{
		"rolled_back":    true,
		"restored_count": restored,
	})
}

func (m *Module) handleUninstall(w http.ResponseWriter, r *http.Request) {
	ctx := r.Context()
	m.mu.Lock()
	defer m.mu.Unlock()

	restored := 0
	if r.URL.Query().Get("keep_tuning") != "true" {
		restored = m.rollbackLocked(ctx)
	}
	if m.store != nil {
		_ = m.store.SetSetting(ctx, settingEnabledKey, "0")
		actor, ip := actorFromRequest(r)
		_ = m.store.WriteAudit(ctx, actor, ip, "netopt.uninstall", "netopt", "success", fmt.Sprintf("restored=%d", restored))
	}
	writeJSON(w, http.StatusOK, map[string]any{
		"uninstalled":    true,
		"restored_count": restored,
	})
}

func writeAtomicFile(path string, data []byte, perm os.FileMode) error {
	tmp := path + ".tmp"
	if err := os.WriteFile(tmp, data, perm); err != nil {
		return err
	}
	return os.Rename(tmp, path)
}

func appendUniqueStr(list []string, val string) []string {
	if slices.Contains(list, val) {
		return list
	}
	return append(list, val)
}

func actorFromRequest(r *http.Request) (string, string) {
	if claims, ok := ipc.ClaimsFromContext(r.Context()); ok {
		return claims.Username, claims.ClientIP
	}
	return "admin", ""
}

func writeJSON(w http.ResponseWriter, code int, payload any) {
	w.Header().Set("Content-Type", "application/json; charset=utf-8")
	w.WriteHeader(code)
	_ = json.NewEncoder(w).Encode(payload)
}

func writeErr(w http.ResponseWriter, status int, code, msg string, detail map[string]any) {
	w.Header().Set("Content-Type", "application/json; charset=utf-8")
	w.WriteHeader(status)
	_ = json.NewEncoder(w).Encode(map[string]any{
		"error": map[string]any{
			"code":    code,
			"message": msg,
			"detail":  detail,
		},
	})
}
