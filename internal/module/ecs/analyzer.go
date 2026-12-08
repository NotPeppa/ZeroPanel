package ecs

import (
	"fmt"
	"math"
	"regexp"
	"strconv"
	"strings"
)

var (
	ansiEscapeRe    = regexp.MustCompile(`\x1b\[[0-9;?]*[a-zA-Z]|\x1b\][^\x07]*\x07`)
	sectionBannerRe = regexp.MustCompile(`^[\-=*#]{4,}\s*(.+?)\s*[\-=*#]{4,}$`)
	shareURLRe      = regexp.MustCompile(`https?://(?:paste\.spiritlhl\.net|pastebin\.com|paste\.[a-z0-9.\-]+|dpaste\.[a-z]+|rentry\.co)/[^\s"'<>]+`)
	floatNumRe      = regexp.MustCompile(`([0-9]+(?:\.[0-9]+)?)`)
	speedUnitRe     = regexp.MustCompile(`(?i)([0-9]+(?:\.[0-9]+)?)\s*(TB/s|GB/s|MB/s|KB/s|Tbps|Gbps|Mbps|Kbps)`)
	dbCiteRe        = regexp.MustCompile(`\[[0-9A-Za-z ]+\]`)
	dnsBLHitRe      = regexp.MustCompile(`(?i)([0-9]+)\s*\(\s*Blacklisted\s*\)`)
	botRatioRe      = regexp.MustCompile(`机器人[^0-9]*([0-9]+(?:\.[0-9]+)?)\s*%`)
	elapsedMinSecRe = regexp.MustCompile(`(?:总共花费|总耗时|花费|耗时|Time\s*Taken)[^0-9\n]*(?:([0-9]+)\s*(?:分|m|min)[^0-9\n]*)?([0-9]+)\s*(?:秒|s|sec)`)
	streamRateRe    = regexp.MustCompile(`(?i)^(copy|scale|add|triad)\s*:\s*([0-9]+(?:\.[0-9]+)?)`)
)

type ReportSection struct {
	ID       string `json:"id"`
	Category string `json:"category"`
	Title    string `json:"title"`
	Content  string `json:"content"`
}

type DimensionScore struct {
	Key     string `json:"key"`
	Label   string `json:"label"`
	Score   int    `json:"score"`
	Tier    string `json:"tier"`
	Summary string `json:"summary"`
}

type HardwareInsight struct {
	CPUModel       string  `json:"cpu_model"`
	CPUCores       string  `json:"cpu_cores"`
	CPUFreq        string  `json:"cpu_freq"`
	CPUCache       string  `json:"cpu_cache"`
	AESNI          string  `json:"aes_ni"`
	VMX            string  `json:"vmx"`
	Virtualization string  `json:"virtualization"`
	Memory         string  `json:"memory"`
	Swap           string  `json:"swap"`
	Disk           string  `json:"disk"`
	OS             string  `json:"os"`
	Kernel         string  `json:"kernel"`
	TCPCC          string  `json:"tcp_cc"`
	NATType        string  `json:"nat_type"`
	ASN            string  `json:"asn"`
	Location       string  `json:"location"`
	SingleScore    int     `json:"single_score"`
	MultiScore     int     `json:"multi_score"`
	BenchMethod    string  `json:"bench_method"`
	MemReadMBs     float64 `json:"mem_read_mbs"`
	MemWriteMBs    float64 `json:"mem_write_mbs"`
	CPUTier        string  `json:"cpu_tier"`
	Verdict        string  `json:"verdict"`
}

type DiskBlockMetric struct {
	BlockSize string  `json:"block_size"`
	ReadMBs   float64 `json:"read_mbs"`
	WriteMBs  float64 `json:"write_mbs"`
	TotalMBs  float64 `json:"total_mbs"`
	TotalIOPS float64 `json:"total_iops"`
	RawLine   string  `json:"raw_line"`
}

type StorageInsight struct {
	Tested     bool              `json:"tested"`
	DiskTier   string            `json:"disk_tier"`
	Rand4KMBs  float64           `json:"rand_4k_mbs"`
	Rand4KIOPS float64           `json:"rand_4k_iops"`
	SeqPeakMBs float64           `json:"seq_peak_mbs"`
	DDSummary  string            `json:"dd_summary,omitempty"`
	Metrics    []DiskBlockMetric `json:"metrics"`
	Verdict    string            `json:"verdict"`
}

type UnlockServiceItem struct {
	Name   string `json:"name"`
	Status string `json:"status"` // unlocked | partial | blocked | unknown
	Native bool   `json:"native"`
	Region string `json:"region"`
	Detail string `json:"detail"`
}

type UnlockInsight struct {
	Tested        bool                `json:"tested"`
	UnlockedCount int                 `json:"unlocked_count"`
	PartialCount  int                 `json:"partial_count"`
	BlockedCount  int                 `json:"blocked_count"`
	Items         []UnlockServiceItem `json:"items"`
	Verdict       string              `json:"verdict"`
}

type SecurityInsight struct {
	Tested         bool     `json:"tested"`
	IPType         string   `json:"ip_type"`
	FraudScore     *int     `json:"fraud_score,omitempty"`
	AbuseScore     *int     `json:"abuse_score,omitempty"`
	BotTrafficPct  *int     `json:"bot_traffic_pct,omitempty"`
	RiskLevel      string   `json:"risk_level"`
	BlacklistClean *bool    `json:"blacklist_clean,omitempty"`
	GoogleOK       *bool    `json:"google_ok,omitempty"`
	Port25Open     *bool    `json:"port25_open,omitempty"`
	Port25Summary  string   `json:"port25_summary"`
	Findings       []string `json:"findings"`
	Verdict        string   `json:"verdict"`
}

type CarrierRouteItem struct {
	Carrier string `json:"carrier"` // 中国电信 | 中国联通 | 中国移动
	Line    string `json:"line"`    // CN2 GIA / AS9929 / CMIN2 / 163 / AS4837 / CMI ...
	Tier    string `json:"tier"`    // premium | standard | detour
	Detail  string `json:"detail"`
}

type SpeedNodeItem struct {
	Node      string  `json:"node"`
	Upload    string  `json:"upload"`
	Download  string  `json:"download"`
	Latency   string  `json:"latency"`
	UpMbps    float64 `json:"up_mbps"`
	DownMbps  float64 `json:"down_mbps"`
	LatencyMs float64 `json:"latency_ms"`
}

type NetworkInsight struct {
	Tested           bool               `json:"tested"`
	RouteTier        string             `json:"route_tier"`
	UpstreamTransit  string             `json:"upstream_transit,omitempty"`
	ChinaLatencyMs   float64            `json:"china_latency_ms,omitempty"`
	ChinaPingAvgMs   int                `json:"china_ping_avg_ms,omitempty"`
	ChinaUpPeakMbps  float64            `json:"china_up_peak_mbps,omitempty"`
	ChinaPingLossPct int                `json:"china_ping_loss_pct,omitempty"`
	Carriers         []CarrierRouteItem `json:"carriers"`
	PeakUpMbps       float64            `json:"peak_up_mbps"`
	PeakDownMbps     float64            `json:"peak_down_mbps"`
	BestLatencyMs    float64            `json:"best_latency_ms"`
	SpeedNodes       []SpeedNodeItem    `json:"speed_nodes"`
	PingNodes        []PingNodeItem     `json:"ping_nodes,omitempty"`
	Verdict          string             `json:"verdict"`
}

type ReportAnalysis struct {
	OverallScore      int              `json:"overall_score"`
	Grade             string           `json:"grade"`
	Headline          string           `json:"headline"`
	ElapsedSec        int              `json:"elapsed_sec,omitempty"`
	ShareURL          string           `json:"share_url"`
	SuitableScenarios []string         `json:"suitable_scenarios"`
	Highlights        []string         `json:"highlights"`
	Warnings          []string         `json:"warnings"`
	Recommendations   []string         `json:"recommendations"`
	Dimensions        []DimensionScore `json:"dimensions"`
	Hardware          HardwareInsight  `json:"hardware"`
	Storage           StorageInsight   `json:"storage"`
	Unlock            UnlockInsight    `json:"unlock"`
	Security          SecurityInsight  `json:"security"`
	Network           NetworkInsight   `json:"network"`
	Sections          []ReportSection  `json:"sections"`
}

// CleanTerminalOutput strips ANSI color codes and collapses spinner carriage-return overwrites.
func CleanTerminalOutput(raw string) string {
	if raw == "" {
		return ""
	}
	noANSI := ansiEscapeRe.ReplaceAllString(raw, "")
	noANSI = strings.ReplaceAll(noANSI, "\r\n", "\n")

	rawLines := strings.Split(noANSI, "\n")
	cleaned := make([]string, 0, len(rawLines))
	for _, ln := range rawLines {
		if idx := strings.LastIndex(ln, "\r"); idx >= 0 {
			tail := strings.TrimSpace(ln[idx+1:])
			if tail != "" {
				ln = ln[idx+1:]
			} else {
				ln = strings.ReplaceAll(ln, "\r", "")
			}
		}
		trimmed := strings.TrimSpace(ln)
		if isSpinnerNoise(trimmed) || isWSHandshakeNoise(trimmed) {
			continue
		}
		cleaned = append(cleaned, strings.TrimRight(ln, " \t"))
	}
	return strings.TrimSpace(strings.Join(cleaned, "\n"))
}

func isWSHandshakeNoise(s string) bool {
	if s == "" {
		return false
	}
	low := strings.ToLower(s)
	if strings.Contains(low, "websocket: bad handshake") {
		return true
	}
	return strings.Contains(low, "bad handshake") &&
		(strings.Contains(low, "websocket") || strings.Contains(low, "wsconn") || strings.Contains(low, "dial:") || strings.Contains(low, "nxtrace") || strings.Contains(low, "leomoe"))
}

func isSpinnerNoise(s string) bool {
	if s == "" {
		return false
	}
	if strings.Contains(s, "正在并发测试中") && strings.Contains(s, "耐心等待") {
		return true
	}
	noisePrefixes := []string{
		"正在进行", "正在检测", "正在测试", "Testing ", "Checking ", "Running ", "Downloading ",
	}
	if len([]rune(s)) < 28 && (strings.HasSuffix(s, "...") || strings.ContainsAny(s, "⠋⠙⠹⠸⠼⠴⠦⠧⠇⠏")) {
		for _, p := range noisePrefixes {
			if strings.Contains(s, p) {
				return true
			}
		}
	}
	return false
}

// AnalyzeReport parses cleaned goecs / spiritLHLS ecs.sh output and synthesizes multi-dimensional insights.
func AnalyzeReport(rawOutput string) ReportAnalysis {
	cleaned := CleanTerminalOutput(rawOutput)
	sections := splitReportSections(cleaned)

	var shareURL string
	if m := shareURLRe.FindString(cleaned); m != "" {
		shareURL = m
	}
	elapsedSec := parseElapsedSeconds(cleaned)

	hw := parseHardwareAndCPU(sections, cleaned)
	st := parseStorage(sections)
	ul := parseUnlock(sections)
	sec := parseSecurityAndEmail(sections)
	netInfo := parseNetworkAndSpeed(sections)

	var dims []DimensionScore
	var highlights []string
	var warnings []string
	var recs []string
	var scenarios []string

	// 1. Hardware & CPU dimension
	hwScore := computeHardwareScore(hw)
	if hw.CPUModel != "" || hw.SingleScore > 0 || hw.MultiScore > 0 {
		summary := hw.CPUTier
		if hw.SingleScore > 0 {
			summary = fmt.Sprintf("%s · 单核 %d / 多核 %d", hw.CPUTier, hw.SingleScore, maxInt(hw.MultiScore, hw.SingleScore))
		} else if hw.CPUModel != "" {
			summary = hw.CPUModel
		}
		dims = append(dims, DimensionScore{
			Key:     "hardware",
			Label:   "处理器与虚拟化",
			Score:   hwScore,
			Tier:    hw.CPUTier,
			Summary: summary,
		})
	}

	// 2. Storage IO dimension
	if st.Tested {
		stScore := computeStorageScore(st)
		summary := st.DiskTier
		if st.Rand4KMBs > 0 {
			summary = fmt.Sprintf("%s · 4K %s · 峰值 %s", st.DiskTier, fmtSpeedShort(st.Rand4KMBs), fmtSpeedShort(maxFloat(st.SeqPeakMBs, st.Rand4KMBs)))
		} else if st.SeqPeakMBs > 0 {
			summary = fmt.Sprintf("%s · 峰值 %s", st.DiskTier, fmtSpeedShort(st.SeqPeakMBs))
		}
		dims = append(dims, DimensionScore{
			Key:     "storage",
			Label:   "磁盘 IO 与存储",
			Score:   stScore,
			Tier:    st.DiskTier,
			Summary: summary,
		})
	}

	// 3. Network & Return Route dimension
	if netInfo.Tested {
		netScore := computeNetworkScore(netInfo)
		summary := netInfo.RouteTier
		if netInfo.PeakDownMbps > 0 || netInfo.PeakUpMbps > 0 {
			summary = fmt.Sprintf("%s · 峰值 ↑%.0f / ↓%.0f Mbps", netInfo.RouteTier, netInfo.PeakUpMbps, netInfo.PeakDownMbps)
		}
		dims = append(dims, DimensionScore{
			Key:     "network",
			Label:   "网络回程与带宽",
			Score:   netScore,
			Tier:    netInfo.RouteTier,
			Summary: summary,
		})
	}

	// 4. IP Purity & Security dimension
	if sec.Tested {
		secScore := computeSecurityScore(sec)
		summary := sec.RiskLevel
		if sec.FraudScore != nil {
			summary = fmt.Sprintf("%s · 欺诈分 %d/100", sec.RiskLevel, *sec.FraudScore)
		}
		dims = append(dims, DimensionScore{
			Key:     "security",
			Label:   "IP 纯净度与风控",
			Score:   secScore,
			Tier:    sec.RiskLevel,
			Summary: summary,
		})
	}

	// 5. Streaming & AI Unlock dimension
	if ul.Tested && len(ul.Items) > 0 {
		ulScore := computeUnlockScore(ul)
		tier := "部分解锁"
		if ulScore >= 85 {
			tier = "全栈畅通"
		} else if ulScore < 45 {
			tier = "机房受限"
		}
		dims = append(dims, DimensionScore{
			Key:     "unlock",
			Label:   "流媒体与 AI 解锁",
			Score:   ulScore,
			Tier:    tier,
			Summary: fmt.Sprintf("解锁 %d 项 · 部分 %d 项 · 受限 %d 项", ul.UnlockedCount, ul.PartialCount, ul.BlockedCount),
		})
	}

	overall := 75
	if len(dims) > 0 {
		sum := 0
		for _, d := range dims {
			sum += d.Score
		}
		overall = int(math.Round(float64(sum) / float64(len(dims))))
	}
	overall = clampInt(overall, 20, 99)
	grade := scoreToGrade(overall)

	// Synthesize Highlights, Warnings, Suitable Scenarios & Actionable Panel Recommendations
	virtUpper := strings.ToUpper(hw.Virtualization)
	if strings.Contains(virtUpper, "KVM") || strings.Contains(virtUpper, "DEDICATED") || strings.Contains(virtUpper, "PHYSICAL") {
		highlights = append(highlights, fmt.Sprintf("采用 %s 完整内核虚拟化架构，支持独立内核调优、BBR 加速与 Docker 容器编排。", hw.Virtualization))
		scenarios = appendUnique(scenarios, "Docker 容器编排", "Web 建站与反向代理")
	} else if strings.Contains(virtUpper, "LXC") || strings.Contains(virtUpper, "OPENVZ") {
		warnings = append(warnings, fmt.Sprintf("当前为 %s 共享宿主机内核容器架构，无法自行修改内核参数，Docker 嵌套与防火墙模块可能受限。", hw.Virtualization))
	}

	if strings.Contains(strings.ToLower(hw.AESNI), "disable") || strings.Contains(hw.AESNI, "✗") || strings.Contains(hw.AESNI, "✘") || strings.Contains(hw.AESNI, "未启用") {
		warnings = append(warnings, "CPU 未开启 AES-NI 硬件加密指令集，高并发 HTTPS / TLS 握手与加密隧道开销会明显升高。")
	}

	if hw.SingleScore >= 2000 {
		highlights = append(highlights, fmt.Sprintf("CPU 单核跑分达 %d（%s），动态脚本、编译构建与高并发请求响应表现优异。", hw.SingleScore, hw.CPUTier))
		scenarios = appendUnique(scenarios, "动态应用与编译构建")
	} else if hw.SingleScore > 0 && hw.SingleScore < 750 {
		warnings = append(warnings, fmt.Sprintf("CPU 单核得分偏低 (%d)，可能为早期至强架构或共享突发限频实例，不建议运行重计算负载。", hw.SingleScore))
	}

	if hw.TCPCC != "" && !strings.Contains(strings.ToLower(hw.TCPCC), "bbr") {
		recs = append(recs, fmt.Sprintf("检测到当前 TCP 拥塞控制算法为 %s，建议开启 BBR（尤其在跨境高延迟链路上可显著提升单连接吞吐）。", hw.TCPCC))
	} else if strings.Contains(strings.ToLower(hw.TCPCC), "bbr") {
		highlights = append(highlights, fmt.Sprintf("内核已启用 %s 拥塞控制加速。", hw.TCPCC))
	}

	// Swap & Low Memory check
	memMiB := parseCapacityMiB(hw.Memory)
	swapMiB := parseCapacityMiB(hw.Swap)
	if memMiB > 0 && memMiB <= 2200 && swapMiB < 256 {
		warnings = append(warnings, fmt.Sprintf("物理内存较小 (%s) 且未配置 Swap，突发并发或安装编译扩展时容易触发 OOM 杀进程。", hw.Memory))
		recs = append(recs, "建议为该小内存节点配置 1~2 GiB Swap 虚拟内存，并在面板「通知与告警」中将该节点内存阈值单独设为 92%。")
	} else if memMiB > 2200 && swapMiB == 0 && strings.Contains(hw.Swap, "未配置") {
		recs = append(recs, "当前系统未挂载 Swap 分区，虽然物理内存充足，配置 1~2 GiB 轻量 Swap 仍有助于应对极端内存尖峰。")
	}

	// Storage checks
	if st.Tested {
		if st.Rand4KMBs >= 30 || st.Rand4KIOPS >= 8000 || st.SeqPeakMBs >= 1000 {
			highlights = append(highlights, fmt.Sprintf("存储达 %s 级别（4K 随机 %s / %.1fk IOPS，大块峰值 %s），可轻松承载高并发数据库与密集随机读写。",
				st.DiskTier, fmtSpeedShort(st.Rand4KMBs), st.Rand4KIOPS/1000.0, fmtSpeedShort(maxFloat(st.SeqPeakMBs, st.Rand4KMBs))))
			scenarios = appendUnique(scenarios, "MySQL / PostgreSQL 高频数据库", "高并发读写存储")
		} else if (st.Rand4KMBs > 0 && st.Rand4KMBs < 3.0) || (st.SeqPeakMBs > 0 && st.SeqPeakMBs < 90) {
			warnings = append(warnings, fmt.Sprintf("磁盘随机/顺序 IO 偏弱（%s），疑似机械硬盘或严格限速云盘，高写入数据库易出现 IO 阻塞。", st.DiskTier))
			recs = append(recs, "建议开启 Redis 内存缓存分担磁盘查询压力，并将面板备份定时在业务低峰期执行。")
		}
	}

	// Network & Route checks
	if netInfo.Tested {
		if strings.Contains(netInfo.RouteTier, "三网精品") {
			highlights = append(highlights, fmt.Sprintf("三网回程包含精品优化线路（%s），中国大陆直连延迟与晚高峰稳定性出色。", netInfo.RouteTier))
			scenarios = appendUnique(scenarios, "中国大陆直连业务")
		} else if strings.Contains(netInfo.RouteTier, "绕行") || strings.Contains(netInfo.RouteTier, "普通") || netInfo.ChinaLatencyMs >= 210 {
			latHint := ""
			if netInfo.ChinaLatencyMs > 0 {
				latHint = fmt.Sprintf("（回程大陆实测约 %.0f ms）", netInfo.ChinaLatencyMs)
			}
			warnings = append(warnings, fmt.Sprintf("回程中国大陆主要走 %s%s，晚高峰跨洋直连容易出现高延迟或丢包抖动。", netInfo.RouteTier, latHint))
			recs = append(recs, "若面向中国大陆访客提供 Web 服务，建议接入 Cloudflare / 亚太边缘 CDN 或使用优质线路反代中转。")
		}
		peakBw := maxFloat(netInfo.PeakUpMbps, netInfo.PeakDownMbps)
		if peakBw >= 850 {
			highlights = append(highlights, fmt.Sprintf("机房本地端口实测峰值达 ↑%.0f / ↓%.0f Mbps（千兆 G口及以上满速接入）。", netInfo.PeakUpMbps, netInfo.PeakDownMbps))
		}
		if (netInfo.ChinaUpPeakMbps > 0 && netInfo.ChinaUpPeakMbps < 25 && netInfo.PeakUpMbps >= 200) || netInfo.ChinaPingLossPct >= 15 {
			var degradeParts []string
			if netInfo.ChinaUpPeakMbps > 0 && netInfo.ChinaUpPeakMbps < 25 {
				degradeParts = append(degradeParts, fmt.Sprintf("直连中国大陆三网上行（即国内访客下载速度）峰值仅 %.1f Mbps", netInfo.ChinaUpPeakMbps))
			}
			if netInfo.ChinaPingLossPct >= 15 {
				degradeParts = append(degradeParts, fmt.Sprintf("全国三网 Ping 测试中有 %d%% 省份节点超时不通 (9999)", netInfo.ChinaPingLossPct))
			}
			warnings = append(warnings, "跨境直连大陆衰减显著："+strings.Join(degradeParts, "，")+"，国内直连体验受限。")
		}
		if peakBw >= 50 {
			suggestAlert := math.Round((peakBw*0.85)/10.0) * 10
			if suggestAlert < 20 {
				suggestAlert = math.Round(peakBw * 0.85)
			}
			recs = append(recs, fmt.Sprintf("实测峰值带宽约 %.0f Mbps（折合 %.1f MB/s），可在面板「通知与告警 → 告警触发规则」中将该节点上下行速率阈值设为 %.0f Mbps 防异常跑满。", peakBw, peakBw/8.0, suggestAlert))
		}
	}

	// Security, Bot Traffic & Port 25 checks
	if sec.Tested {
		if sec.FraudScore != nil {
			if *sec.FraudScore <= 25 {
				highlights = append(highlights, fmt.Sprintf("Scamalytics 等主流风控库欺诈分仅 %d/100，且黑名单检测干净。", *sec.FraudScore))
			} else if *sec.FraudScore >= 65 {
				warnings = append(warnings, fmt.Sprintf("IP 欺诈风险分偏高 (%d/100)，同网段可能存在历史滥用或代理标记，风控敏感业务易受阻。", *sec.FraudScore))
			}
		}
		if sec.BotTrafficPct != nil && *sec.BotTrafficPct >= 70 {
			warnings = append(warnings, fmt.Sprintf("Cloudflare 统计该 ASN/网段自动化机器人流量占比高达 %d%%，接入高强度 CF 盾的平台（如 Claude / Perplexity）易拦截该 IP。", *sec.BotTrafficPct))
		}
		if sec.GoogleOK != nil && !*sec.GoogleOK {
			warnings = append(warnings, "Google 搜索可行性检测为 NO，从该节点直接抓取 Google 搜索可能触发人机验证或阻断。")
		}
		if sec.BlacklistClean != nil && !*sec.BlacklistClean {
			warnings = append(warnings, "检测到 IP 命中安全/反垃圾黑名单记录，直连发信或访问严苛 WAF 站点可能被拒。")
		}
		if sec.Port25Open != nil {
			if *sec.Port25Open {
				highlights = append(highlights, sec.Port25Summary+"，具备部署外发邮件服务的基础网络条件。")
				scenarios = appendUnique(scenarios, "自建邮件服务")
			} else {
				recs = append(recs, "宿主机已封禁出站 25 端口（主流云厂商防垃圾邮件策略）；面板邮件告警请使用 465 SSL / 587 STARTTLS 端口。")
			}
		}
	}

	// Unlock checks
	if ul.Tested && len(ul.Items) > 0 {
		var aiOK, aiBlocked, mediaOK []string
		for _, it := range ul.Items {
			low := strings.ToLower(it.Name)
			isAI := strings.Contains(low, "chatgpt") || strings.Contains(low, "claude") ||
				strings.Contains(low, "gemini") || strings.Contains(low, "deepseek") ||
				strings.Contains(low, "grok") || strings.Contains(low, "copilot") || strings.Contains(low, "perplexity") || strings.Contains(low, "sora")
			isMedia := strings.Contains(low, "netflix") || strings.Contains(low, "disney") ||
				strings.Contains(low, "youtube") || strings.Contains(low, "tiktok") || strings.Contains(low, "prime video") || strings.Contains(low, "spotify")

			if it.Status == "unlocked" {
				if isAI {
					aiOK = appendUnique(aiOK, it.Name)
				} else if isMedia {
					mediaOK = appendUnique(mediaOK, it.Name)
				}
			} else if it.Status == "blocked" && isAI {
				aiBlocked = appendUnique(aiBlocked, it.Name)
			}
		}
		if len(aiOK) > 0 {
			label := strings.Join(aiOK, "/")
			if len(aiOK) > 3 {
				label = strings.Join(aiOK[:3], "/") + " 等"
			}
			scenarios = appendUnique(scenarios, "AI 接口调用 ("+label+")")
		}
		if len(aiBlocked) > 0 && len(aiOK) > 0 {
			warnings = append(warnings, fmt.Sprintf("AI 平台解锁分化：%s 可正常访问，但 %s 已被封禁 (Banned)。", strings.Join(aiOK[:minInt(len(aiOK), 3)], "/"), strings.Join(aiBlocked, "/")))
		}
		if len(mediaOK) >= 2 {
			scenarios = appendUnique(scenarios, "海外流媒体解锁")
		}
	}

	if len(scenarios) == 0 {
		scenarios = []string{"轻量 Web 站点与反向代理", "自动化运维与定时任务节点"}
	}
	if len(highlights) == 0 {
		highlights = append(highlights, "基础环境检测通过，主机各项运行指标处于正常工作区间。")
	}
	if len(recs) == 0 {
		recs = append(recs, "当前主机软硬件指标均衡，建议开启面板 Fail2ban 防爆破与定期自动备份保障生产安全。")
	}

	headline := buildExecutiveHeadline(grade, hw, st, netInfo, sec)

	return ReportAnalysis{
		OverallScore:      overall,
		Grade:             grade,
		Headline:          headline,
		ElapsedSec:        elapsedSec,
		ShareURL:          shareURL,
		SuitableScenarios: scenarios,
		Highlights:        highlights,
		Warnings:          warnings,
		Recommendations:   recs,
		Dimensions:        dims,
		Hardware:          hw,
		Storage:           st,
		Unlock:            ul,
		Security:          sec,
		Network:           netInfo,
		Sections:          sections,
	}
}

func parseElapsedSeconds(cleaned string) int {
	if m := elapsedMinSecRe.FindStringSubmatch(cleaned); len(m) == 3 {
		mins, _ := strconv.Atoi(m[1])
		secs, _ := strconv.Atoi(m[2])
		return mins*60 + secs
	}
	return 0
}

func splitReportSections(cleaned string) []ReportSection {
	lines := strings.Split(cleaned, "\n")
	var sections []ReportSection
	curTitle := "版本与环境概览"
	curCat := "basic"
	var buf []string

	flush := func() {
		body := strings.TrimSpace(strings.Join(buf, "\n"))
		if body == "" {
			buf = nil
			return
		}
		sections = append(sections, ReportSection{
			ID:       fmt.Sprintf("sec-%d", len(sections)+1),
			Category: curCat,
			Title:    curTitle,
			Content:  body,
		})
		buf = nil
	}

	for _, ln := range lines {
		trim := strings.TrimSpace(ln)
		if m := sectionBannerRe.FindStringSubmatch(trim); len(m) == 2 {
			cand := strings.TrimSpace(m[1])
			if hasLetterOrCJK(cand) && len([]rune(cand)) <= 56 {
				// Keep bracketed sub-headers like `===[ IPV4 跨国平台 ]===` or `===[ Multination ]===` inside the active section!
				if isInlineSubBanner(cand, curCat) {
					buf = append(buf, ln)
					continue
				}
				flush()
				curTitle = shortenBannerTitle(cand)
				curCat = classifySectionTitle(cand)
				continue
			}
		}
		buf = append(buf, ln)
	}
	flush()
	return sections
}

func isInlineSubBanner(cand, curCat string) bool {
	if strings.HasPrefix(cand, "[") && strings.HasSuffix(cand, "]") {
		return true
	}
	low := strings.ToLower(cand)
	if curCat == "unlock" && (strings.Contains(low, "跨国") || strings.Contains(low, "multination") ||
		strings.Contains(low, "ipv4") || strings.Contains(low, "ipv6") ||
		strings.Contains(low, "north america") || strings.Contains(low, "hong kong") ||
		strings.Contains(low, "taiwan") || strings.Contains(low, "japan") || strings.Contains(low, "global")) {
		return true
	}
	return false
}

func shortenBannerTitle(cand string) string {
	// Trim "--感谢xxx" / "--基于xxx" attribution suffix for cleaner UI tab buttons while keeping core title
	for _, sep := range []string{"--感谢", "--基于", "--本脚本"} {
		if idx := strings.Index(cand, sep); idx > 0 {
			return strings.TrimSpace(cand[:idx])
		}
	}
	return cand
}

func classifySectionTitle(title string) string {
	low := strings.ToLower(title)
	switch {
	case strings.Contains(low, "基础") || strings.Contains(low, "basic") || strings.Contains(low, "system info"):
		return "basic"
	case strings.Contains(low, "cpu"):
		return "cpu"
	case strings.Contains(low, "内存") || strings.Contains(low, "memory"):
		return "memory"
	case strings.Contains(low, "硬盘") || strings.Contains(low, "磁盘") || strings.Contains(low, "disk") || strings.Contains(low, "fio") || strings.Contains(low, "yabs"):
		return "disk"
	case strings.Contains(low, "流媒体") || strings.Contains(low, "解锁") || strings.Contains(low, "tiktok") || strings.Contains(low, "unlock") || strings.Contains(low, "media"):
		return "unlock"
	case strings.Contains(low, "邮件") || strings.Contains(low, "email") || strings.Contains(low, "port 25") || strings.Contains(low, "portchecker"):
		return "email"
	case strings.Contains(low, "ip质量") || strings.Contains(low, "安全") || strings.Contains(low, "欺诈") || strings.Contains(low, "security") || strings.Contains(low, "ip quality"):
		return "security"
	case strings.Contains(low, "回程") && !strings.Contains(low, "延迟") ||
		strings.Contains(low, "路由") || strings.Contains(low, "线路") ||
		strings.Contains(low, "route") || strings.Contains(low, "backtrace") || strings.Contains(low, "nexttrace") || strings.Contains(low, "traceroute"):
		return "route"
	case strings.Contains(low, "测速") || strings.Contains(low, "延迟") || strings.Contains(low, "speed") || strings.Contains(low, "ping"):
		return "speed"
	default:
		return "other"
	}
}

func parseHardwareAndCPU(sections []ReportSection, full string) HardwareInsight {
	hw := HardwareInsight{
		BenchMethod: "sysbench",
		CPUTier:     "主流云服务器",
	}

	for _, ln := range strings.Split(full, "\n") {
		k, v, ok := splitKeyVal(ln)
		if ok {
			kl := strings.ToLower(k)
			switch {
			case strings.Contains(kl, "cpu 型号") || strings.Contains(kl, "cpu型号") || kl == "cpu model":
				if hw.CPUModel == "" {
					hw.CPUModel = v
				}
			case strings.Contains(kl, "cpu 核心") || strings.Contains(kl, "cpu核心") || strings.Contains(kl, "cpu 数量") || strings.Contains(kl, "cpu数量") || kl == "cpu cores":
				if hw.CPUCores == "" {
					hw.CPUCores = v
				}
			case strings.Contains(kl, "cpu 频率") || strings.Contains(kl, "cpu频率") || kl == "cpu frequency":
				if hw.CPUFreq == "" {
					hw.CPUFreq = v
				}
			case strings.Contains(kl, "cpu 缓存") || strings.Contains(kl, "cpu缓存") || kl == "cpu cache":
				if hw.CPUCache == "" {
					hw.CPUCache = v
				}
			case strings.Contains(kl, "aes-ni"):
				hw.AESNI = v
			case strings.Contains(kl, "vm-x") || strings.Contains(kl, "amd-v"):
				hw.VMX = v
			case strings.Contains(kl, "虚拟化") || kl == "virtualization" || kl == "virt":
				if hw.Virtualization == "" {
					hw.Virtualization = v
				}
			case kl == "内存" || kl == "总内存" || kl == "memory" || kl == "ram":
				if hw.Memory == "" {
					hw.Memory = v
				}
			case kl == "swap" || strings.Contains(kl, "虚拟内存"):
				if hw.Swap == "" {
					vl := strings.ToLower(v)
					if strings.Contains(vl, "no swap") || strings.Contains(vl, "none") || strings.Contains(vl, "未检测") {
						hw.Swap = "未配置 (0 MiB)"
					} else {
						hw.Swap = v
					}
				}
			case strings.Contains(kl, "硬盘空间") || strings.Contains(kl, "总硬盘") || kl == "disk space" || kl == "total disk":
				if hw.Disk == "" {
					hw.Disk = v
				}
			case kl == "系统" || kl == "操作系统" || kl == "os":
				if hw.OS == "" {
					hw.OS = v
				}
			case kl == "内核" || kl == "kernel":
				if hw.Kernel == "" {
					hw.Kernel = v
				}
			case strings.Contains(kl, "tcp") && (strings.Contains(kl, "加速") || strings.Contains(kl, "拥塞") || strings.Contains(kl, "cc")):
				hw.TCPCC = v
			case strings.Contains(kl, "nat类型") || strings.Contains(kl, "nat 类型") || kl == "nat type":
				hw.NATType = v
			case strings.Contains(kl, "ipv4 asn") || kl == "asn" || kl == "isp" || strings.Contains(kl, "运营商"):
				if hw.ASN == "" {
					hw.ASN = v
				}
			case (strings.Contains(kl, "location") || strings.Contains(kl, "位置") || kl == "地区") && !strings.Contains(kl, "ipv6"):
				if hw.Location == "" {
					hw.Location = v
				}
			}
		}

		low := strings.ToLower(strings.TrimSpace(ln))
		if strings.Contains(low, "geekbench") {
			hw.BenchMethod = "geekbench"
		}
		if (strings.Contains(low, "1 线程") || strings.Contains(low, "1线程") || strings.Contains(low, "单核") || strings.Contains(low, "1 thread") || strings.Contains(low, "single-core") || strings.Contains(low, "single core")) &&
			(strings.Contains(low, "得分") || strings.Contains(low, "score")) {
			if sc := extractLastInt(ln); sc > 0 {
				hw.SingleScore = sc
			}
		} else if (strings.Contains(low, "线程") || strings.Contains(low, "多核") || strings.Contains(low, "thread") || strings.Contains(low, "multi-core") || strings.Contains(low, "multi core")) &&
			(strings.Contains(low, "得分") || strings.Contains(low, "score")) {
			if sc := extractLastInt(ln); sc > 0 && sc != hw.SingleScore {
				hw.MultiScore = sc
			}
		}
	}

	for _, sec := range sections {
		if sec.Category != "memory" {
			continue
		}
		for _, ln := range strings.Split(sec.Content, "\n") {
			trim := strings.TrimSpace(ln)
			low := strings.ToLower(trim)
			// STREAM table lines without inline unit (`Copy:   13130.8   0.0129`)
			if m := streamRateRe.FindStringSubmatch(trim); len(m) == 3 {
				if val, err := strconv.ParseFloat(m[2], 64); err == nil && val > 0 {
					op := strings.ToLower(m[1])
					if op == "copy" || op == "add" {
						if val > hw.MemReadMBs {
							hw.MemReadMBs = val
						}
					} else if op == "triad" || op == "scale" {
						if val > hw.MemWriteMBs {
							hw.MemWriteMBs = val
						}
					}
					continue
				}
			}
			mbs := extractSpeedMBs(ln)
			if mbs <= 0 {
				continue
			}
			if strings.Contains(low, "读") || strings.Contains(low, "read") || strings.Contains(low, "copy") {
				if mbs > hw.MemReadMBs {
					hw.MemReadMBs = mbs
				}
			} else if strings.Contains(low, "写") || strings.Contains(low, "write") {
				if mbs > hw.MemWriteMBs {
					hw.MemWriteMBs = mbs
				}
			}
		}
	}

	effSingle := hw.SingleScore
	if effSingle == 0 && hw.MultiScore > 0 {
		effSingle = hw.MultiScore
	}
	switch {
	case effSingle >= 3200:
		hw.CPUTier = "旗舰高频算力"
		hw.Verdict = fmt.Sprintf("处理器 (%s) 单核算力达到旗舰水准 (%d 分)，适合高并发后端、大型构建与低延迟计算负载。", defaultStr(hw.CPUModel, "现代高频核心"), hw.SingleScore)
	case effSingle >= 1700:
		hw.CPUTier = "高性能现代核心"
		hw.Verdict = fmt.Sprintf("处理器 (%s) 算力充沛（单核 %d / 多核 %d），运行动态站点、容器集群与数据库游刃有余。", defaultStr(hw.CPUModel, "高性能实例"), effSingle, maxInt(hw.MultiScore, effSingle))
	case effSingle >= 800:
		hw.CPUTier = "主流均衡云实例"
		hw.Verdict = fmt.Sprintf("处理器 (%s) 处于主流云服务器算力区间（单核 %d / 多核 %d），满足中小型 Web 站点、反向代理与日常容器服务。", defaultStr(hw.CPUModel, "标准云实例"), effSingle, maxInt(hw.MultiScore, effSingle))
	case effSingle > 0:
		hw.CPUTier = "入门 / 共享受限型"
		hw.Verdict = fmt.Sprintf("处理器单核跑分偏低 (%d 分)，可能为早期架构或共享限频实例，建议以轻量静态站点、反代网关或低负载任务为主。", effSingle)
	default:
		if hw.CPUModel != "" {
			hw.Verdict = fmt.Sprintf("识别到处理器 %s（虚拟化：%s），本次未执行 CPU 压测跑分。", hw.CPUModel, defaultStr(hw.Virtualization, "未知"))
		} else {
			hw.Verdict = "本次测评未包含处理器信息。"
		}
	}
	return hw
}

// parseStorage supports:
// 1. YABS transposed 2-column FIO tables (`Block Size | 4k (IOPS) | 64k (IOPS)` followed by `Read | ...`, `Write | ...`, `Total | ...`)
// 2. Row-per-block FIO tables (`/root | 4k | 58 MB/s | 58 MB/s | 116 MB/s`)
// 3. LemonBench DD tables (`100MB-4K Block   835 MB/s (203.92 K IOPS)   2.7 GB/s (670.15 K IOPS)`) and generic DD lines.
func parseStorage(sections []ReportSection) StorageInsight {
	var st StorageInsight

	fioOrder := []string{}
	fioMap := make(map[string]*DiskBlockMetric)
	getFio := func(blk string) *DiskBlockMetric {
		if m, ok := fioMap[blk]; ok {
			return m
		}
		m := &DiskBlockMetric{BlockSize: blk}
		fioMap[blk] = m
		fioOrder = append(fioOrder, blk)
		return m
	}

	ddOrder := []string{}
	ddMap := make(map[string]*DiskBlockMetric)
	var ddPeakWrite, ddPeakRead float64

	blockOrderRank := []string{"4K", "64K", "512K", "1M"}

	for _, sec := range sections {
		if sec.Category != "disk" {
			continue
		}
		var activeTransposedCols []string

		for _, ln := range strings.Split(sec.Content, "\n") {
			trim := strings.TrimSpace(ln)
			if trim == "" {
				continue
			}
			low := strings.ToLower(trim)

			// A. Transposed YABS FIO table (`Block Size | 4k (IOPS) | 64k (IOPS)`)
			if strings.Contains(trim, "|") {
				cells := strings.Split(trim, "|")
				head := strings.ToLower(strings.TrimSpace(cells[0]))
				if strings.HasPrefix(head, "block size") || strings.Contains(head, "块大小") && !strings.Contains(low, "测试路径") {
					activeTransposedCols = nil
					for _, cell := range cells[1:] {
						activeTransposedCols = append(activeTransposedCols, detectBlockToken(cell))
					}
					continue
				}

				if len(activeTransposedCols) > 0 && (head == "read" || head == "write" || head == "total" || head == "读" || head == "写" || head == "总和") {
					for idx, blk := range activeTransposedCols {
						if blk == "" || idx+1 >= len(cells) {
							continue
						}
						cell := cells[idx+1]
						sp := extractSpeedMBs(cell)
						iops := extractMaxIOPS(cell)
						if sp <= 0 && iops <= 0 {
							continue
						}
						m := getFio(blk)
						switch head {
						case "read", "读":
							m.ReadMBs = sp
							if m.TotalIOPS == 0 && iops > 0 {
								m.TotalIOPS += iops
							}
						case "write", "写":
							m.WriteMBs = sp
							if iops > m.TotalIOPS {
								m.TotalIOPS = iops
							}
						case "total", "总和":
							m.TotalMBs = sp
							if iops > 0 {
								m.TotalIOPS = iops
							}
						}
					}
					continue
				}
			}

			// B. Row-per-block FIO table (`/root | 4k | read | write | total` or `4k  read  write  total`)
			rowBlk := detectLeadingOrCellBlock(trim)
			speeds := extractAllSpeedsMBs(trim)
			if rowBlk != "" && len(speeds) > 0 && !strings.Contains(low, "block") {
				m := getFio(rowBlk)
				if len(speeds) >= 3 {
					m.ReadMBs, m.WriteMBs, m.TotalMBs = speeds[0], speeds[1], speeds[2]
				} else if len(speeds) == 2 {
					m.ReadMBs, m.WriteMBs = speeds[0], speeds[1]
					m.TotalMBs = m.ReadMBs + m.WriteMBs
				} else {
					m.TotalMBs = speeds[0]
				}
				if iops := extractMaxIOPS(trim); iops > m.TotalIOPS {
					m.TotalIOPS = iops
				}
				continue
			}

			// C. LemonBench DD lines (`100MB-4K Block   835 MB/s (203.92 K IOPS, 0.13s)   2.7 GB/s (670.15 K IOPS, 0.04s)`)
			if strings.Contains(low, "4k block") || strings.Contains(low, "1m block") ||
				(strings.Contains(low, "dd") || strings.Contains(low, "顺序") || strings.Contains(low, "直写") || strings.Contains(low, "读写")) && len(speeds) > 0 {
				if len(speeds) == 0 {
					continue
				}
				blk := "SEQ"
				if strings.Contains(low, "4k") {
					blk = "4K (DD)"
				} else if strings.Contains(low, "1m") {
					blk = "1M (DD)"
				}
				var wSp, rSp, totSp float64
				if len(speeds) >= 2 && strings.Contains(low, "block") {
					// LemonBench DD columns: Write speed first, Read speed second
					wSp, rSp = speeds[0], speeds[1]
					totSp = maxFloat(wSp, rSp)
					if wSp > ddPeakWrite {
						ddPeakWrite = wSp
					}
					if rSp > ddPeakRead {
						ddPeakRead = rSp
					}
				} else {
					totSp = speeds[0]
					wSp = speeds[0]
					if totSp > ddPeakWrite {
						ddPeakWrite = totSp
					}
				}
				ddM := &DiskBlockMetric{
					BlockSize: blk,
					ReadMBs:   rSp,
					WriteMBs:  wSp,
					TotalMBs:  totSp,
					TotalIOPS: extractMaxIOPS(trim),
					RawLine:   trim,
				}
				if _, exists := ddMap[blk]; !exists {
					ddOrder = append(ddOrder, blk)
				}
				ddMap[blk] = ddM
			}
		}
	}

	if len(fioMap) > 0 {
		st.Tested = true
		// Emit FIO metrics in canonical 4K -> 64K -> 512K -> 1M order
		added := make(map[string]bool)
		for _, k := range append(blockOrderRank, fioOrder...) {
			m, ok := fioMap[k]
			if !ok || added[k] {
				continue
			}
			added[k] = true
			if m.TotalMBs == 0 && (m.ReadMBs > 0 || m.WriteMBs > 0) {
				m.TotalMBs = m.ReadMBs + m.WriteMBs
			}
			st.Metrics = append(st.Metrics, *m)
			if k == "4K" {
				st.Rand4KMBs = m.TotalMBs
				st.Rand4KIOPS = m.TotalIOPS
			}
			if m.TotalMBs > st.SeqPeakMBs {
				st.SeqPeakMBs = m.TotalMBs
			}
		}
		if ddPeakWrite > 0 || ddPeakRead > 0 {
			st.DDSummary = fmt.Sprintf("DD 直写峰值 %s · 直读峰值 %s", fmtSpeedShort(ddPeakWrite), fmtSpeedShort(ddPeakRead))
		}
	} else if len(ddMap) > 0 {
		st.Tested = true
		for _, k := range ddOrder {
			m := ddMap[k]
			st.Metrics = append(st.Metrics, *m)
			if strings.HasPrefix(k, "4K") {
				st.Rand4KMBs = m.WriteMBs
				st.Rand4KIOPS = m.TotalIOPS
			}
			if m.TotalMBs > st.SeqPeakMBs {
				st.SeqPeakMBs = m.TotalMBs
			}
		}
	}

	if !st.Tested {
		return st
	}

	switch {
	case st.Rand4KMBs >= 40 || st.Rand4KIOPS >= 10000 || st.SeqPeakMBs >= 1200:
		st.DiskTier = "企业级 NVMe SSD"
		st.Verdict = fmt.Sprintf("FIO 4K 随机混合吞吐达 %s (%.1fk IOPS)，大块顺序峰值达 %s，属于高性能本地/企业级 NVMe SSD，非常适合高频数据库与容器持久化。",
			fmtSpeedShort(st.Rand4KMBs), st.Rand4KIOPS/1000.0, fmtSpeedShort(maxFloat(st.SeqPeakMBs, st.Rand4KMBs)))
	case st.Rand4KMBs >= 10 || st.Rand4KIOPS >= 2500 || st.SeqPeakMBs >= 300:
		st.DiskTier = "高速 SSD 云盘"
		st.Verdict = fmt.Sprintf("磁盘随机与顺序吞吐良好（峰值 %s），属于主流 SSD / 高性能分布式云盘，可稳定承载常规建站、MySQL 与业务日志。",
			fmtSpeedShort(maxFloat(st.SeqPeakMBs, st.Rand4KMBs)))
	case st.SeqPeakMBs >= 85 || st.Rand4KMBs >= 2.5:
		st.DiskTier = "标准限速云盘 / SATA"
		st.Verdict = fmt.Sprintf("磁盘吞吐处于基础云盘水平（峰值 %s），常规 Web 服务无压力，但重度随机写数据库建议搭配内存缓存。",
			fmtSpeedShort(maxFloat(st.SeqPeakMBs, st.Rand4KMBs)))
	default:
		st.DiskTier = "机械盘 HDD / IO 受限"
		st.Verdict = "磁盘随机 IOPS 与顺序带宽明显偏低，疑似机械硬盘或高超售限速存储，不建议部署高并发落盘数据库。"
	}
	if st.DDSummary != "" {
		st.Verdict += "（另附 " + st.DDSummary + "）"
	}
	return st
}

func detectBlockToken(cell string) string {
	low := strings.ToLower(strings.TrimSpace(cell))
	for _, tok := range []string{"512k", "64k", "4k", "1m"} {
		if strings.HasPrefix(low, tok) || strings.Contains(low, " "+tok) {
			return strings.ToUpper(tok)
		}
	}
	return ""
}

func detectLeadingOrCellBlock(line string) string {
	cleaned := strings.ReplaceAll(strings.ToLower(line), "|", " ")
	for _, tok := range strings.Fields(cleaned) {
		switch tok {
		case "4k", "64k", "512k", "1m":
			return strings.ToUpper(tok)
		}
	}
	return ""
}

type unlockPlatformRule struct {
	canonical string
	aliases   []string
	skipSub   []string
}

var unlockPlatformRules = []unlockPlatformRule{
	{canonical: "ChatGPT", aliases: []string{"chatgpt", "openai"}},
	{canonical: "Claude", aliases: []string{"claude"}},
	{canonical: "Gemini", aliases: []string{"google gemini", "gemini"}},
	{canonical: "DeepSeek", aliases: []string{"deepseek"}},
	{canonical: "Grok", aliases: []string{"grok"}},
	{canonical: "Perplexity", aliases: []string{"perplexity ai", "perplexity"}},
	{canonical: "Copilot", aliases: []string{"microsoft copilot", "copilot"}},
	{canonical: "Sora", aliases: []string{"sora"}},
	{canonical: "MetaAI", aliases: []string{"metaai", "meta ai"}},
	{canonical: "Netflix", aliases: []string{"netflix"}, skipSub: []string{"netflix cdn"}},
	{canonical: "Disney+", aliases: []string{"disney+", "disney plus"}},
	{canonical: "YouTube", aliases: []string{"youtube region", "youtube premium", "youtube"}, skipSub: []string{"youtube cdn"}},
	{canonical: "TikTok", aliases: []string{"tiktok region", "tiktok"}},
	{canonical: "Prime Video", aliases: []string{"amazon prime video", "prime video"}},
	{canonical: "Spotify", aliases: []string{"spotify registration", "spotify"}},
	{canonical: "Steam", aliases: []string{"steam store", "steam"}},
	{canonical: "Bilibili", aliases: []string{"bilibili anime", "bilibili"}},
	{canonical: "Reddit", aliases: []string{"reddit"}},
	{canonical: "X / Twitter", aliases: []string{"x (formerly twitter)", "twitter"}},
	{canonical: "Apple", aliases: []string{"apple"}},
}

// whitespaceColRe splits two-column UnlockTests lines like `ChatGPT          YES (Region: US)` or `Claude           Banned`
var whitespaceColRe = regexp.MustCompile(`^([A-Za-z0-9+._()/ \-]{2,30}?)\s{2,}(.+)$`)

func parseUnlock(sections []ReportSection) UnlockInsight {
	var ul UnlockInsight
	seen := make(map[string]int)

	for _, sec := range sections {
		if sec.Category != "unlock" {
			continue
		}
		isIPv6Block := false
		isDedicatedTikTokSec := strings.Contains(strings.ToLower(sec.Title), "tiktok")

		for _, ln := range strings.Split(sec.Content, "\n") {
			trim := strings.TrimSpace(strings.TrimLeft(strings.TrimSpace(ln), "-•*"))
			if trim == "" {
				continue
			}
			lowTrim := strings.ToLower(trim)
			if strings.Contains(lowTrim, "ipv6") && (strings.Contains(lowTrim, "===") || strings.Contains(lowTrim, "[")) {
				isIPv6Block = true
				continue
			}
			if strings.Contains(lowTrim, "ipv4") && (strings.Contains(lowTrim, "===") || strings.Contains(lowTrim, "[")) {
				isIPv6Block = false
				continue
			}

			k, v, ok := splitUnlockLine(trim)
			if !ok || v == "" {
				continue
			}
			matchedName := matchUnlockPlatform(k)
			if matchedName == "" {
				continue
			}
			status, native, region := classifyUnlockValue(v)
			if status == "unknown" {
				continue
			}

			ul.Tested = true
			item := UnlockServiceItem{
				Name:   matchedName,
				Status: status,
				Native: native,
				Region: region,
				Detail: v,
			}

			if idx, exists := seen[matchedName]; exists {
				// Dedicated lmc999 TikTok check failing after UnlockTests `TTP` -> downgrade to partial
				if isDedicatedTikTokSec && matchedName == "TikTok" && status == "blocked" && ul.Items[idx].Status == "unlocked" {
					ul.Items[idx].Status = "partial"
					ul.Items[idx].Detail += " / 区域脚本 Failed"
					continue
				}
				// Prefer IPv4 primary result unless IPv4 wasn't unlocked and IPv6 unlocked
				if !isIPv6Block && statusRank(item.Status) >= statusRank(ul.Items[idx].Status) {
					ul.Items[idx] = item
				} else if isIPv6Block && ul.Items[idx].Status == "blocked" && item.Status == "unlocked" {
					item.Region = defaultStr(item.Region, "IPv6")
					ul.Items[idx] = item
				}
			} else {
				seen[matchedName] = len(ul.Items)
				ul.Items = append(ul.Items, item)
			}
		}
	}

	for _, it := range ul.Items {
		switch it.Status {
		case "unlocked":
			ul.UnlockedCount++
		case "partial":
			ul.PartialCount++
		case "blocked":
			ul.BlockedCount++
		}
	}

	if !ul.Tested {
		return ul
	}
	if ul.UnlockedCount >= 6 && ul.BlockedCount == 0 {
		ul.Verdict = fmt.Sprintf("共识别 %d 项核心流媒体与 AI 服务，全部畅通解锁，跨区媒体与 AI 兼容性极佳。", len(ul.Items))
	} else if ul.UnlockedCount > 0 || ul.PartialCount > 0 {
		ul.Verdict = fmt.Sprintf("共识别 %d 项主流平台：%d 项解锁可用、%d 项部分受限、%d 项被封禁 (Banned/NO)。",
			len(ul.Items), ul.UnlockedCount, ul.PartialCount, ul.BlockedCount)
	} else {
		ul.Verdict = "主流流媒体与 AI 服务大多处于封禁或受限状态，该机房 IP 段可能被各大平台集中标记为 IDC 代理段。"
	}
	return ul
}

func splitUnlockLine(trim string) (string, string, bool) {
	// First try whitespace-aligned 2-column format (`ChatGPT        YES (Region: US)` / `Disney+        : YES (Region: HK)`)
	if m := whitespaceColRe.FindStringSubmatch(trim); len(m) == 3 {
		k := strings.TrimSpace(strings.TrimSuffix(strings.TrimSpace(m[1]), ":"))
		v := strings.TrimSpace(strings.TrimLeft(m[2], ":： \t"))
		if k != "" && v != "" && !strings.Contains(k, ":") {
			return k, v, true
		}
	}
	return splitKeyVal(trim)
}

func matchUnlockPlatform(label string) string {
	low := strings.ToLower(strings.TrimSpace(label))
	for _, rule := range unlockPlatformRules {
		skip := false
		for _, sk := range rule.skipSub {
			if strings.Contains(low, sk) {
				skip = true
				break
			}
		}
		if skip {
			continue
		}
		for _, al := range rule.aliases {
			if low == al || strings.HasPrefix(low, al+" ") || strings.HasPrefix(low, al+"(") {
				return rule.canonical
			}
		}
	}
	return ""
}

var explicitRegionRe = regexp.MustCompile(`(?i)region\s*[:=]\s*([A-Za-z0-9 _\-]{2,18})`)
var bracketRegionRe = regexp.MustCompile(`(?:【|\[|\()([A-Z]{2,3})(?:】|\]|\))`)

func classifyUnlockValue(val string) (status string, native bool, region string) {
	low := strings.ToLower(strings.TrimSpace(val))
	if low == "" || strings.HasPrefix(low, "n/a") || strings.Contains(low, "no ipv6 support") ||
		strings.Contains(low, "network connection") || low == "error" {
		return "unknown", false, ""
	}

	if m := explicitRegionRe.FindStringSubmatch(val); len(m) == 2 {
		reg := strings.TrimSpace(m[1])
		// Condense `US FLORIDA` -> `US`, `USA` -> `US`
		fields := strings.Fields(reg)
		if len(fields) > 0 {
			reg = strings.ToUpper(fields[0])
			if reg == "USA" {
				reg = "US"
			}
			if len(reg) > 7 {
				reg = reg[:7]
			}
			region = reg
		}
	} else if m := bracketRegionRe.FindStringSubmatch(val); len(m) == 2 {
		cand := strings.ToUpper(m[1])
		if cand != "NO" && cand != "OK" && cand != "NA" && cand != "YES" {
			region = cand
		}
	}

	native = strings.Contains(low, "原生") || strings.Contains(low, "native")

	if strings.Contains(low, "originals only") || strings.Contains(low, "仅自制") ||
		strings.Contains(low, "仅网页") || strings.Contains(low, "web only") ||
		strings.Contains(low, "rate limited") || strings.Contains(low, "restricted") || strings.Contains(low, "部分") {
		return "partial", native, region
	}
	if strings.HasPrefix(low, "yes") || strings.Contains(low, "原生解锁") ||
		(strings.Contains(low, "解锁") && !strings.Contains(low, "不解锁") && !strings.Contains(low, "未解锁")) ||
		strings.Contains(low, "unlocked") || strings.HasPrefix(low, "支持") {
		return "unlocked", native, region
	}
	if strings.HasPrefix(low, "no") || strings.Contains(low, "banned") ||
		strings.Contains(low, "blocked") || strings.Contains(low, "failed") ||
		strings.Contains(low, "不支持") || strings.Contains(low, "未解锁") || strings.Contains(low, "封禁") {
		return "blocked", false, region
	}
	return "unknown", false, region
}

func statusRank(s string) int {
	switch s {
	case "unlocked":
		return 3
	case "partial":
		return 2
	case "blocked":
		return 1
	default:
		return 0
	}
}

var knownMailProviders = map[string]bool{
	"qq": true, "163": true, "sohu": true, "yandex": true, "gmail": true,
	"outlook": true, "office365": true, "yahoo": true, "mailcom": true, "mailru": true,
	"aol": true, "gmx": true, "sina": true, "apple": true, "fastmail": true,
	"protonmail": true, "mxroute": true, "namecrane": true, "xyamail": true, "zohomail": true,
	"inbox_eu": true, "free_fr": true,
}

func parseSecurityAndEmail(sections []ReportSection) SecurityInsight {
	sec := SecurityInsight{
		RiskLevel: "常规机房信誉",
	}

	var maxFraud int
	var hasFraud bool
	var maxAbuse int
	var hasAbuse bool
	var p25OK, p25Fail int
	var mainstreamP25OK int

	for _, s := range sections {
		if s.Category != "security" && s.Category != "email" {
			continue
		}
		inIPv6Block := false

		for _, ln := range strings.Split(s.Content, "\n") {
			trim := strings.TrimSpace(ln)
			if trim == "" {
				continue
			}
			low := strings.ToLower(trim)
			if low == "ipv6:" {
				inIPv6Block = true
				continue
			}
			if low == "ipv4:" {
				inIPv6Block = false
				continue
			}

			// 1. Portchecker whitespace matrix rows (`Gmail   OK   OK ...` or `Gmail   ✘   ✘   ✔ ...` or `ProtonMail✘ ...`)
			if s.Category == "email" {
				padded := strings.NewReplacer("✔", " ✔ ", "✘", " ✘ ", "✓", " ✓ ", "✗", " ✗ ").Replace(trim)
				fields := strings.Fields(padded)
				if len(fields) >= 3 && knownMailProviders[strings.ToLower(fields[0])] {
					sec.Tested = true
					p25Cell := strings.ToUpper(fields[1])
					if p25Cell == "OK" || p25Cell == "YES" || p25Cell == "✔" || p25Cell == "✓" {
						p25OK++
						provLow := strings.ToLower(fields[0])
						if provLow == "gmail" || provLow == "outlook" || provLow == "office365" || provLow == "qq" {
							mainstreamP25OK++
						}
					} else if p25Cell == "TO" || p25Cell == "--" || p25Cell == "RF" || p25Cell == "ER" || p25Cell == "NO" || p25Cell == "✘" || p25Cell == "✗" {
						p25Fail++
					}
					continue
				}
			}

			// Strip `[0 3 7 C]` database index tags before value inspection
			cleanLine := strings.TrimSpace(dbCiteRe.ReplaceAllString(trim, ""))
			cleanLow := strings.ToLower(cleanLine)

			// 2. Fraud & Abuse Scores
			if strings.Contains(cleanLow, "欺诈得分") || strings.Contains(cleanLow, "fraud") || strings.Contains(cleanLow, "scamalytics") || strings.Contains(cleanLow, "风险得分") {
				if sc := extractBoundedScore(cleanLine, 0, 100); sc >= 0 {
					sec.Tested = true
					if !inIPv6Block || !hasFraud {
						if !hasFraud || sc > maxFraud {
							maxFraud = sc
							hasFraud = true
						}
					}
					sec.Findings = appendMax(sec.Findings, cleanLine, 6)
				}
			}
			if strings.Contains(cleanLow, "滥用得分") || strings.Contains(cleanLow, "abuse score") {
				if sc := extractBoundedScore(cleanLine, 0, 100); sc >= 0 {
					sec.Tested = true
					if !hasAbuse || sc > maxAbuse {
						maxAbuse = sc
						hasAbuse = true
					}
				}
			}

			// 3. Cloudflare Bot vs Human Traffic Ratio
			if m := botRatioRe.FindStringSubmatch(cleanLine); len(m) == 2 {
				if f, err := strconv.ParseFloat(m[1], 64); err == nil {
					pct := int(math.Round(f))
					sec.BotTrafficPct = &pct
					sec.Tested = true
				}
			}

			// 4. IP Usage Type
			if !inIPv6Block && (strings.Contains(cleanLow, "ip类型") || strings.Contains(cleanLow, "ip 类型") || strings.Contains(cleanLow, "使用类型") || strings.Contains(cleanLow, "usage type")) {
				if _, v, ok := splitKeyVal(cleanLine); ok && v != "" && sec.IPType == "" {
					sec.Tested = true
					sec.IPType = humanizeIPUsageType(v)
				}
			}

			// 5. DNS-Blacklist & Spamhaus checks
			if m := dnsBLHitRe.FindStringSubmatch(cleanLine); len(m) == 2 {
				hits, _ := strconv.Atoi(m[1])
				sec.Tested = true
				if !inIPv6Block || sec.BlacklistClean == nil {
					clean := hits == 0
					sec.BlacklistClean = &clean
				}
				continue
			}
			if strings.Contains(cleanLow, "恶意记录数") {
				if sc := extractBoundedScore(cleanLine, 0, 999); sc >= 0 && sec.BlacklistClean == nil {
					clean := sc == 0
					sec.BlacklistClean = &clean
					sec.Tested = true
				}
			} else if strings.Contains(cleanLow, "spamhaus") || (strings.Contains(cleanLow, "黑名单") && !strings.Contains(cleanLow, "黑名单记录统计") && !strings.Contains(cleanLow, "黑名单网站")) {
				sec.Tested = true
				if strings.Contains(cleanLow, "clean") || strings.Contains(cleanLow, "无") || strings.Contains(cleanLow, "正常") || strings.Contains(cleanLow, "0/") {
					if sec.BlacklistClean == nil {
						t := true
						sec.BlacklistClean = &t
					}
				} else if strings.Contains(cleanLow, "listed") || strings.Contains(cleanLow, "命中") {
					f := false
					sec.BlacklistClean = &f
				}
			}

			// 6. Google Search Feasibility (`Google搜索可行性：NO` / `Google 搜索验证: 正常`)
			if strings.Contains(cleanLow, "google") && (strings.Contains(cleanLow, "搜索") || strings.Contains(cleanLow, "search") || strings.Contains(cleanLow, "可行性")) {
				sec.Tested = true
				if _, v, ok := splitKeyVal(cleanLine); ok {
					vl := strings.ToLower(v)
					gok := strings.Contains(vl, "yes") || strings.Contains(vl, "正常") || strings.Contains(vl, "ok") || strings.Contains(vl, "无需")
					sec.GoogleOK = &gok
				}
			}

			// 7. Colon-formatted Port 25 fallback (`Gmail : Yes`, `Local Port 25 : Blocked`)
			if s.Category == "email" || strings.Contains(cleanLow, "25端口") || strings.Contains(cleanLow, "port 25") {
				if strings.HasPrefix(cleanLow, "localport") {
					continue
				}
				if k, v, ok := splitKeyVal(cleanLine); ok {
					kl := strings.ToLower(k)
					if strings.Contains(kl, "gmail") || strings.Contains(kl, "outlook") || strings.Contains(kl, "tencent") || strings.Contains(kl, "port 25") || strings.Contains(kl, "25端口") {
						vl := strings.ToLower(v)
						if strings.HasPrefix(vl, "yes") || strings.Contains(vl, "open") || strings.Contains(vl, "可用") || strings.Contains(vl, "✓") || strings.Contains(vl, "✔") {
							p25OK++
							mainstreamP25OK++
							sec.Tested = true
						} else if strings.HasPrefix(vl, "no") || strings.Contains(vl, "block") || strings.Contains(vl, "closed") || strings.Contains(vl, "不通") || strings.Contains(vl, "✗") || strings.Contains(vl, "✘") {
							p25Fail++
							sec.Tested = true
						}
					}
				}
			}
		}
	}

	if hasAbuse {
		sec.AbuseScore = &maxAbuse
	}
	if hasFraud {
		sec.FraudScore = &maxFraud
		switch {
		case maxFraud <= 25:
			if sec.BotTrafficPct != nil && *sec.BotTrafficPct >= 75 {
				sec.RiskLevel = "低欺诈分 · 高机房爬虫段"
			} else {
				sec.RiskLevel = "纯净低风险"
			}
		case maxFraud <= 60:
			sec.RiskLevel = "常规机房信誉"
		default:
			sec.RiskLevel = "高风控标记"
		}
	} else if strings.Contains(sec.IPType, "住宅") || strings.Contains(sec.IPType, "家宽") {
		sec.RiskLevel = "原生家宽/商宽"
	}

	if p25OK > 0 || p25Fail > 0 {
		open := mainstreamP25OK > 0 || (p25OK > 0 && p25OK >= p25Fail)
		sec.Port25Open = &open
		switch {
		case p25OK > 0 && p25Fail == 0:
			sec.Port25Summary = fmt.Sprintf("出站 25 端口全网畅通 (%d/%d 邮局可达)", p25OK, p25OK)
		case open && p25Fail > 0:
			sec.Port25Summary = fmt.Sprintf("出站 25 端口部分可达 (%d/%d 邮局连通，Gmail/QQ 等主流可达)", p25OK, p25OK+p25Fail)
		default:
			sec.Port25Summary = "出站 25 端口被阻断（请使用 465/587 加密发信）"
		}
	}

	if !sec.Tested {
		return sec
	}

	var vParts []string
	if sec.FraudScore != nil {
		vParts = append(vParts, fmt.Sprintf("欺诈风险评分 %d/100", *sec.FraudScore))
	}
	if sec.BlacklistClean != nil && *sec.BlacklistClean {
		vParts = append(vParts, "全量 DNS 黑名单零命中")
	}
	if sec.BotTrafficPct != nil && *sec.BotTrafficPct >= 70 {
		vParts = append(vParts, fmt.Sprintf("但 Cloudflare 识别同段机器人流量达 %d%%（会导致部分严苛 AI/搜索站点拦截）", *sec.BotTrafficPct))
	}
	if sec.Port25Summary != "" {
		vParts = append(vParts, sec.Port25Summary)
	}
	if len(vParts) > 0 {
		sec.Verdict = strings.Join(vParts, "；") + "。"
	} else {
		sec.Verdict = "当前 IP 属于标准云数据中心网段，常规 Web 建站与服务器通信不受影响。"
	}
	return sec
}

func humanizeIPUsageType(raw string) string {
	fields := strings.Fields(strings.ToLower(raw))
	hasBiz, hasHost, hasISP := false, false, false
	for _, f := range fields {
		switch f {
		case "business", "commercial":
			hasBiz = true
		case "hosting", "datacenter", "data":
			hasHost = true
		case "isp", "residential":
			hasISP = true
		}
	}
	switch {
	case hasISP && !hasHost:
		return "原生家宽 / ISP"
	case hasBiz && hasHost:
		return "商业 / 机房混合段 (Business + Hosting)"
	case hasBiz:
		return "商业宽带 (Business)"
	case hasHost:
		return "数据中心机房 (Hosting)"
	default:
		return strings.TrimSpace(raw)
	}
}

func parseNetworkAndSpeed(sections []ReportSection) NetworkInsight {
	netInfo := NetworkInsight{
		RouteTier: "标准直连线路",
	}

	carrierDefs := []struct {
		name string
		keys []string
	}{
		{name: "中国电信", keys: []string{"电信", "telecom", "chinanet"}},
		{name: "中国联通", keys: []string{"联通", "unicom"}},
		{name: "中国移动", keys: []string{"移动", "mobile", "cmcc"}},
	}

	type voteTally struct {
		v4Counts   map[string]int
		v4Tier     map[string]string
		v4Samples  map[string]string
		v6Premium  string
		chinaLatMs float64
		detourNote string
	}
	tallies := map[string]*voteTally{
		"中国电信": {v4Counts: map[string]int{}, v4Tier: map[string]string{}, v4Samples: map[string]string{}},
		"中国联通": {v4Counts: map[string]int{}, v4Tier: map[string]string{}, v4Samples: map[string]string{}},
		"中国移动": {v4Counts: map[string]int{}, v4Tier: map[string]string{}, v4Samples: map[string]string{}},
	}

	transitNames := []struct {
		asn  string
		name string
	}{
		{"AS174", "AS174 Cogent"},
		{"AS1299", "AS1299 Arelion"},
		{"AS2914", "AS2914 NTT"},
		{"AS3356", "AS3356 Lumen"},
		{"AS6461", "AS6461 Zayo"},
		{"AS6939", "AS6939 HE"},
		{"AS3257", "AS3257 GTT"},
		{"AS6453", "AS6453 Tata"},
	}
	var transits []string
	var serverInNorthAmerica bool

	for _, sec := range sections {
		if sec.Category == "route" {
			curTraceCarrier := ""
			traceSawEurope := false

			for _, ln := range strings.Split(sec.Content, "\n") {
				trim := strings.TrimSpace(ln)
				if trim == "" || strings.Contains(trim, "检测不到回程路由节点") || strings.Contains(trim, "检测不到已知线路") {
					continue
				}
				if strings.Contains(trim, "国家: US") || strings.Contains(trim, "国家: CA") ||
					((strings.Contains(trim, "美国") || strings.Contains(trim, "加拿大")) && extractLeadingMs(trim) > 0 && extractLeadingMs(trim) < 30) {
					serverInNorthAmerica = true
				}

				// Detect international transit ASNs in NextTrace hops
				for _, tr := range transitNames {
					if strings.Contains(trim, tr.asn+" ") || strings.Contains(trim, tr.asn+"\t") {
						transits = appendUnique(transits, tr.name)
					}
				}

				// NextTrace target header line (e.g. `广州电信 58.60.188.222` or `广州电信 - ICMP v4 - traceroute to 58.60.188.222...`)
				low := strings.ToLower(trim)
				lineLabelCheck, _ := classifyCarrierLine(trim)
				isTracerouteHeader := strings.Contains(low, "traceroute to")
				isShortTargetHeader := !strings.Contains(trim, "ms") && !strings.Contains(trim, "[") && !strings.ContainsAny(trim, ":：") && lineLabelCheck == "" && len([]rune(trim)) <= 36
				if isTracerouteHeader || isShortTargetHeader {
					matchedHeader := ""
					for _, cd := range carrierDefs {
						for _, kw := range cd.keys {
							if strings.Contains(low, kw) {
								matchedHeader = cd.name
								break
							}
						}
					}
					if matchedHeader != "" {
						curTraceCarrier = matchedHeader
						traceSawEurope = false
						continue
					}
				}

				// NextTrace hop line (e.g. `246.40 ms  AS4134 ... 中国 广东 深圳`)
				if curTraceCarrier != "" && strings.Contains(trim, "ms") {
					if strings.Contains(trim, "英国") || strings.Contains(trim, "德国") || strings.Contains(trim, "法国") || strings.Contains(trim, "荷兰") {
						traceSawEurope = true
					}
					if strings.Contains(trim, "中国") && !strings.Contains(trim, "香港") {
						if hopLat := extractLeadingMs(trim); hopLat > 20 && hopLat < 1500 {
							tl := tallies[curTraceCarrier]
							tl.chinaLatMs = hopLat
							if serverInNorthAmerica && traceSawEurope {
								tl.detourNote = "经欧洲绕行回内地"
							}
							netInfo.Tested = true
						}
					}
					continue
				}

				// Backtrace summary line (`北京电信v4 219.141.140.10   电信163   [普通线路]`)
				isV6 := strings.Contains(low, "v6 ") || strings.Contains(low, "ipv6")
				for _, cd := range carrierDefs {
					matched := false
					for _, kw := range cd.keys {
						if strings.Contains(low, kw) {
							matched = true
							break
						}
					}
					if !matched {
						continue
					}
					lineTag, tier := classifyCarrierLine(trim)
					if lineTag == "" {
						continue
					}
					netInfo.Tested = true
					tl := tallies[cd.name]
					if isV6 {
						if tier == "premium" && tl.v6Premium == "" {
							tl.v6Premium = lineTag
						}
					} else {
						tl.v4Counts[lineTag]++
						tl.v4Tier[lineTag] = tier
						if tl.v4Samples[lineTag] == "" {
							tl.v4Samples[lineTag] = trim
						}
					}
				}
			}
		} else if sec.Category == "speed" {
			for _, ln := range strings.Split(sec.Content, "\n") {
				trim := strings.TrimSpace(ln)
				if trim == "" || strings.HasPrefix(trim, "-") || strings.HasPrefix(trim, "=") {
					continue
				}
				low := strings.ToLower(trim)
				if (strings.Contains(low, "位置") && strings.Contains(low, "上传")) || (strings.Contains(low, "node") && strings.Contains(low, "upload")) {
					continue
				}

				mbpsMatches := speedUnitRe.FindAllStringSubmatch(trim, -1)
				if len(mbpsMatches) >= 2 {
					up := toMbps(mbpsMatches[0][1], mbpsMatches[0][2])
					down := toMbps(mbpsMatches[1][1], mbpsMatches[1][2])
					lat := extractLatencyMs(trim)
					nodeName := extractSpeedNodeName(trim)
					netInfo.Tested = true
					if up > netInfo.PeakUpMbps {
						netInfo.PeakUpMbps = up
					}
					if down > netInfo.PeakDownMbps {
						netInfo.PeakDownMbps = down
					}
					if strings.Contains(nodeName, "电信") || strings.Contains(nodeName, "联通") || strings.Contains(nodeName, "移动") {
						if up > netInfo.ChinaUpPeakMbps {
							netInfo.ChinaUpPeakMbps = up
						}
					}
					if lat > 0 && (netInfo.BestLatencyMs == 0 || lat < netInfo.BestLatencyMs) {
						netInfo.BestLatencyMs = lat
					}
					if len(netInfo.SpeedNodes) < 12 {
						netInfo.SpeedNodes = append(netInfo.SpeedNodes, SpeedNodeItem{
							Node:      nodeName,
							Upload:    mbpsMatches[0][0],
							Download:  mbpsMatches[1][0],
							Latency:   formatLatency(lat),
							UpMbps:    up,
							DownMbps:  down,
							LatencyMs: lat,
						})
					}
					continue
				}

				// Parse nationwide China Ping matrix cells (`电信武汉  213 | 电信北京  9999 |`)
				if nodes := extractPingNodesFromLine(trim, false); len(nodes) > 0 {
					netInfo.PingNodes = append(netInfo.PingNodes, nodes...)
				}
			}
		} else if sec.Category == "basic" || sec.Category == "other" {
			// Also support standalone raw Ping matrix pastes without a section banner
			for _, ln := range strings.Split(sec.Content, "\n") {
				if nodes := extractPingNodesFromLine(ln, true); len(nodes) > 0 {
					netInfo.PingNodes = append(netInfo.PingNodes, nodes...)
				}
			}
		}
	}

	if len(netInfo.PingNodes) > 0 {
		netInfo.Tested = true
		var pingValidSum, pingValidCnt, pingTimeoutCnt, chinaTotalCnt int
		for _, pn := range netInfo.PingNodes {
			if pn.Region == "海外地区" && pn.Province == "" {
				continue
			}
			chinaTotalCnt++
			if pn.Timeout {
				pingTimeoutCnt++
			} else if pn.LatencyMs > 0 {
				pingValidSum += pn.LatencyMs
				pingValidCnt++
			}
		}
		if pingValidCnt > 0 {
			netInfo.ChinaPingAvgMs = int(math.Round(float64(pingValidSum) / float64(pingValidCnt)))
		}
		if chinaTotalCnt >= 3 || (chinaTotalCnt > 0 && pingTimeoutCnt > 0) {
			netInfo.ChinaPingLossPct = int(math.Round(float64(pingTimeoutCnt) * 100.0 / float64(chinaTotalCnt)))
		}
	}

	if len(transits) > 0 {
		netInfo.UpstreamTransit = strings.Join(transits, " / ")
	}

	var chinaLatSum float64
	var chinaLatCnt int
	var hasMinorityPremium bool

	for _, cd := range carrierDefs {
		tl := tallies[cd.name]
		if len(tl.v4Counts) == 0 && tl.v6Premium == "" && tl.chinaLatMs == 0 {
			continue
		}

		// Pick majority IPv4 line
		primaryLine := ""
		primaryCnt := 0
		minorityPremium := ""
		for lineName, cnt := range tl.v4Counts {
			if cnt > primaryCnt || (cnt == primaryCnt && routeTierRank(tl.v4Tier[lineName]) > routeTierRank(tl.v4Tier[primaryLine])) {
				primaryLine = lineName
				primaryCnt = cnt
			}
			if tl.v4Tier[lineName] == "premium" {
				minorityPremium = lineName
			}
		}

		tier := tl.v4Tier[primaryLine]
		displayLine := primaryLine
		if displayLine == "" && tl.v6Premium != "" {
			displayLine = tl.v6Premium + " (仅 IPv6)"
			tier = "standard"
		}
		if minorityPremium != "" && minorityPremium != primaryLine {
			displayLine += fmt.Sprintf(" (局部 %s)", strings.TrimSuffix(minorityPremium, " 精品网"))
			hasMinorityPremium = true
		} else if tl.v6Premium != "" && tier != "premium" {
			displayLine += fmt.Sprintf(" (v6 %s)", strings.TrimSuffix(tl.v6Premium, " 精品网"))
			hasMinorityPremium = true
		}

		if tl.detourNote != "" {
			tier = "detour"
			displayLine += " · " + tl.detourNote
		}
		if tl.chinaLatMs > 0 {
			displayLine += fmt.Sprintf(" (~%.0fms)", tl.chinaLatMs)
			chinaLatSum += tl.chinaLatMs
			chinaLatCnt++
		}

		netInfo.Carriers = append(netInfo.Carriers, CarrierRouteItem{
			Carrier: cd.name,
			Line:    displayLine,
			Tier:    defaultStr(tier, "standard"),
			Detail:  tl.v4Samples[primaryLine],
		})
	}

	if chinaLatCnt > 0 {
		netInfo.ChinaLatencyMs = chinaLatSum / float64(chinaLatCnt)
	}

	premiumCount := 0
	detourCount := 0
	for _, c := range netInfo.Carriers {
		if c.Tier == "premium" {
			premiumCount++
		} else if c.Tier == "detour" {
			detourCount++
		}
	}
	switch {
	case premiumCount >= 2:
		netInfo.RouteTier = "三网精品优化回程"
	case premiumCount == 1:
		netInfo.RouteTier = "单网精品优化回程"
	case detourCount >= 1:
		netInfo.RouteTier = "普通国际骨干 (含跨洲绕路)"
	case len(netInfo.Carriers) > 0 && hasMinorityPremium:
		netInfo.RouteTier = "三大普通骨干 (局部方向精品)"
	case len(netInfo.Carriers) > 0:
		netInfo.RouteTier = "三大普通骨干直连"
	default:
		if netInfo.PeakDownMbps >= 500 || netInfo.PeakUpMbps >= 500 {
			netInfo.RouteTier = "大带宽高速接入"
		} else if netInfo.ChinaPingAvgMs > 0 {
			switch {
			case netInfo.ChinaPingAvgMs <= 80:
				netInfo.RouteTier = "全国低延迟直连"
			case netInfo.ChinaPingAvgMs <= 180:
				netInfo.RouteTier = "全国常规直连延迟"
			default:
				netInfo.RouteTier = "跨境高延迟链路"
			}
		}
	}

	if !netInfo.Tested {
		return netInfo
	}

	var parts []string
	if netInfo.UpstreamTransit != "" {
		parts = append(parts, "国际上游经 "+netInfo.UpstreamTransit+" 传输")
	}
	if len(netInfo.Carriers) > 0 {
		var cTags []string
		for _, c := range netInfo.Carriers {
			cTags = append(cTags, fmt.Sprintf("%s %s", strings.TrimPrefix(c.Carrier, "中国"), c.Line))
		}
		parts = append(parts, "回程："+strings.Join(cTags, " / "))
	}
	if netInfo.PeakUpMbps > 0 || netInfo.PeakDownMbps > 0 {
		parts = append(parts, fmt.Sprintf("机房测速峰值 ↑%.0f / ↓%.0f Mbps", netInfo.PeakUpMbps, netInfo.PeakDownMbps))
	}
	if netInfo.ChinaUpPeakMbps > 0 && netInfo.ChinaUpPeakMbps < netInfo.PeakUpMbps*0.2 {
		parts = append(parts, fmt.Sprintf("回程大陆三网上行峰值 %.1f Mbps", netInfo.ChinaUpPeakMbps))
	}
	if netInfo.ChinaPingAvgMs > 0 {
		parts = append(parts, fmt.Sprintf("全国三网 Ping 均延 %d ms", netInfo.ChinaPingAvgMs))
	}
	if netInfo.ChinaPingLossPct > 0 {
		parts = append(parts, fmt.Sprintf("全国三网 Ping 节点超时率 %d%%", netInfo.ChinaPingLossPct))
	}
	netInfo.Verdict = strings.Join(parts, "；") + "。"
	return netInfo
}

func classifyCarrierLine(line string) (label string, tier string) {
	up := strings.ToUpper(line)
	switch {
	case strings.Contains(up, "CN2GIA") || strings.Contains(up, "CN2 GIA") || strings.Contains(up, "59.43"):
		return "CN2 GIA 精品网", "premium"
	case strings.Contains(up, "CTGNET") || strings.Contains(up, "CTG"):
		return "CTGNet 精品网", "premium"
	case strings.Contains(up, "9929") || strings.Contains(up, "CUII"):
		return "AS9929 精品网", "premium"
	case strings.Contains(up, "CMIN2") || strings.Contains(up, "58807"):
		return "CMIN2 精品网", "premium"
	case strings.Contains(up, "10099") || strings.Contains(up, "CUG"):
		return "CUG 10099 优化", "premium"
	case strings.Contains(up, "CN2GT") || strings.Contains(up, "CN2 GT") || strings.Contains(up, "CN2"):
		return "CN2 半程优化", "standard"
	case strings.Contains(up, "4837"):
		if strings.Contains(line, "绕") {
			return "AS4837 (绕路)", "detour"
		}
		return "AS4837 普通骨干", "standard"
	case strings.Contains(up, "CMI") || strings.Contains(up, "58453") || strings.Contains(up, "9808"):
		if strings.Contains(line, "绕") {
			return "移动 CMI (绕路)", "detour"
		}
		return "移动 CMI 普通线", "standard"
	case strings.Contains(up, "163") || strings.Contains(up, "202.97") || strings.Contains(up, "4134"):
		if strings.Contains(line, "绕") {
			return "163 骨干 (绕路)", "detour"
		}
		return "163 普通骨干", "standard"
	case strings.Contains(line, "绕美") || strings.Contains(line, "绕欧") || strings.Contains(line, "绕行"):
		return "国际绕行线路", "detour"
	case strings.Contains(line, "精品线路") || strings.Contains(line, "优质线路"):
		return "优化精品线路", "premium"
	case strings.Contains(line, "普通线路") || strings.Contains(line, "直连"):
		return "普通骨干线路", "standard"
	default:
		return "", ""
	}
}

func routeTierRank(t string) int {
	switch t {
	case "premium":
		return 3
	case "standard":
		return 2
	case "detour":
		return 1
	default:
		return 0
	}
}

// --- Scoring Helpers ---

func computeHardwareScore(hw HardwareInsight) int {
	score := 74
	sc := hw.SingleScore
	if sc == 0 && hw.MultiScore > 0 {
		sc = hw.MultiScore / 2
	}
	switch {
	case sc >= 3200:
		score = 96
	case sc >= 2000:
		score = 89
	case sc >= 1100:
		score = 81
	case sc >= 750:
		score = 72
	case sc > 0:
		score = 56
	}
	vu := strings.ToUpper(hw.Virtualization)
	if strings.Contains(vu, "LXC") || strings.Contains(vu, "OPENVZ") {
		score -= 10
	}
	if strings.Contains(strings.ToLower(hw.AESNI), "disable") || strings.Contains(hw.AESNI, "✗") || strings.Contains(hw.AESNI, "✘") {
		score -= 8
	}
	return clampInt(score, 30, 99)
}

func computeStorageScore(st StorageInsight) int {
	switch st.DiskTier {
	case "企业级 NVMe SSD":
		if st.Rand4KIOPS >= 80000 || st.SeqPeakMBs >= 3000 {
			return 98
		}
		return 95
	case "高速 SSD 云盘":
		return 84
	case "标准限速云盘 / SATA":
		return 70
	default:
		return 48
	}
}

func computeNetworkScore(n NetworkInsight) int {
	score := 74
	switch n.RouteTier {
	case "三网精品优化回程":
		score = 95
	case "单网精品优化回程":
		score = 86
	case "大带宽高速接入":
		score = 84
	case "三大普通骨干 (局部方向精品)":
		score = 77
	case "三大普通骨干直连":
		score = 74
	default:
		score = 64
	}
	peak := maxFloat(n.PeakUpMbps, n.PeakDownMbps)
	if peak >= 850 {
		score += 5
	} else if peak > 0 && peak < 30 {
		score -= 8
	}
	if n.ChinaLatencyMs >= 260 {
		score -= 4
	}
	if n.ChinaUpPeakMbps > 0 && n.ChinaUpPeakMbps < 15 {
		score -= 10
	}
	if n.ChinaPingLossPct >= 20 {
		score -= 8
	}
	return clampInt(score, 35, 98)
}

func computeSecurityScore(s SecurityInsight) int {
	score := 80
	if s.FraudScore != nil {
		score = 96 - int(float64(*s.FraudScore)*0.55)
	}
	if s.BlacklistClean != nil && !*s.BlacklistClean {
		score -= 15
	}
	if s.BotTrafficPct != nil && *s.BotTrafficPct >= 75 {
		score -= 8
	}
	if s.GoogleOK != nil && !*s.GoogleOK {
		score -= 6
	}
	return clampInt(score, 30, 98)
}

func computeUnlockScore(u UnlockInsight) int {
	total := u.UnlockedCount + u.PartialCount + u.BlockedCount
	if total == 0 {
		return 70
	}
	pts := float64(u.UnlockedCount)*1.0 + float64(u.PartialCount)*0.55
	ratio := pts / float64(total)
	return clampInt(int(math.Round(35+ratio*62)), 35, 98)
}

func scoreToGrade(score int) string {
	switch {
	case score >= 88:
		return "S"
	case score >= 76:
		return "A"
	case score >= 62:
		return "B"
	default:
		return "C"
	}
}

func buildExecutiveHeadline(grade string, hw HardwareInsight, st StorageInsight, netInfo NetworkInsight, sec SecurityInsight) string {
	var tags []string
	if hw.Virtualization != "" {
		tags = append(tags, hw.Virtualization+" 架构")
	}
	if hw.SingleScore > 0 {
		tags = append(tags, hw.CPUTier)
	}
	if st.Tested && st.DiskTier != "" {
		tags = append(tags, st.DiskTier)
	}
	if netInfo.Tested && netInfo.RouteTier != "" {
		tags = append(tags, netInfo.RouteTier)
	}
	if sec.Tested && sec.RiskLevel != "" {
		tags = append(tags, sec.RiskLevel)
	}
	if len(tags) == 0 {
		return fmt.Sprintf("综合评级 %s · 基础环境测评完成", grade)
	}
	return strings.Join(tags, " · ")
}

// --- Primitive Parsing Utilities ---

func splitKeyVal(line string) (string, string, bool) {
	idxColon := strings.Index(line, ":")
	idxFull := strings.Index(line, "：")
	idx := -1
	sepLen := 1
	if idxColon >= 0 && (idxFull < 0 || idxColon < idxFull) {
		if !strings.HasPrefix(strings.ToLower(strings.TrimSpace(line)), "http") {
			idx = idxColon
			sepLen = 1
		}
	} else if idxFull >= 0 {
		idx = idxFull
		sepLen = len("：")
	}
	if idx <= 0 {
		return "", "", false
	}
	k := strings.TrimSpace(line[:idx])
	v := strings.TrimSpace(line[idx+sepLen:])
	if k == "" || len([]rune(k)) > 36 {
		return "", "", false
	}
	return k, v, true
}

func extractLastInt(s string) int {
	matches := floatNumRe.FindAllString(s, -1)
	if len(matches) == 0 {
		return 0
	}
	last := matches[len(matches)-1]
	f, err := strconv.ParseFloat(last, 64)
	if err != nil {
		return 0
	}
	return int(math.Round(f))
}

func extractBoundedScore(s string, minV, maxV int) int {
	target := s
	// Match after the LAST colon on lines like `欺诈得分(越低越好): 0`
	if idx := strings.LastIndex(s, ":"); idx >= 0 && idx+1 < len(s) {
		target = s[idx+1:]
	} else if idx := strings.LastIndex(s, "："); idx >= 0 && idx+len("：") < len(s) {
		target = s[idx+len("："):]
	}
	matches := floatNumRe.FindAllString(target, -1)
	for _, m := range matches {
		f, err := strconv.ParseFloat(m, 64)
		if err != nil {
			continue
		}
		iv := int(math.Round(f))
		if iv >= minV && iv <= maxV {
			return iv
		}
	}
	return -1
}

func extractSpeedMBs(s string) float64 {
	all := extractAllSpeedsMBs(s)
	var best float64
	for _, v := range all {
		if v > best {
			best = v
		}
	}
	return best
}

func extractAllSpeedsMBs(s string) []float64 {
	matches := speedUnitRe.FindAllStringSubmatch(s, -1)
	var out []float64
	for _, m := range matches {
		val, err := strconv.ParseFloat(m[1], 64)
		if err != nil {
			continue
		}
		switch strings.ToUpper(m[2]) {
		case "TB/S":
			out = append(out, val*1024*1024)
		case "GB/S":
			out = append(out, val*1024)
		case "MB/S":
			out = append(out, val)
		case "KB/S":
			out = append(out, val/1024.0)
		case "GBPS":
			out = append(out, val*125.0)
		case "MBPS":
			out = append(out, val/8.0)
		}
	}
	return out
}

func fmtSpeedShort(mbs float64) string {
	if mbs >= 1024 {
		return fmt.Sprintf("%.2f GB/s", mbs/1024.0)
	}
	return fmt.Sprintf("%.1f MB/s", mbs)
}

func toMbps(numStr, unit string) float64 {
	val, err := strconv.ParseFloat(numStr, 64)
	if err != nil {
		return 0
	}
	switch strings.ToUpper(unit) {
	case "TBPS":
		return val * 1_000_000
	case "GBPS":
		return val * 1000
	case "MBPS":
		return val
	case "KBPS":
		return val / 1000.0
	case "GB/S":
		return val * 8000
	case "MB/S":
		return val * 8
	case "KB/S":
		return val * 8 / 1000.0
	default:
		return val
	}
}

// iopsParenOrTokenRe matches `(125.2k)`, `(203.92 K IOPS, 0.13s)`, `(1536 IOPS, 0.65s)`, or `62.5k iops`
var iopsParenRe = regexp.MustCompile(`(?i)\(\s*([0-9]+(?:\.[0-9]+)?)\s*([km]?)\s*(?:iops)?(?:\s*,[^)]*)?\)`)
var iopsExplicitRe = regexp.MustCompile(`(?i)([0-9]+(?:\.[0-9]+)?)\s*([km]?)\s*iops`)

func extractMaxIOPS(line string) float64 {
	var best float64
	for _, re := range []*regexp.Regexp{iopsParenRe, iopsExplicitRe} {
		for _, m := range re.FindAllStringSubmatch(line, -1) {
			// Skip pure elapsed seconds like `(0.13s)`
			if strings.HasSuffix(strings.ToLower(strings.TrimSpace(m[0])), "s)") && !strings.Contains(strings.ToLower(m[0]), "iops") {
				continue
			}
			v, err := strconv.ParseFloat(m[1], 64)
			if err != nil {
				continue
			}
			switch strings.ToLower(m[2]) {
			case "k":
				v *= 1000
			case "m":
				v *= 1_000_000
			}
			if v > best {
				best = v
			}
		}
	}
	return best
}

var latencyMsRe = regexp.MustCompile(`(?i)([0-9]+(?:\.[0-9]+)?)\s*ms`)
var leadingMsRe = regexp.MustCompile(`^\s*([0-9]+(?:\.[0-9]+)?)\s*ms\b`)

func extractLatencyMs(line string) float64 {
	if m := latencyMsRe.FindStringSubmatch(line); len(m) == 2 {
		v, _ := strconv.ParseFloat(m[1], 64)
		return v
	}
	return 0
}

func extractLeadingMs(line string) float64 {
	if m := leadingMsRe.FindStringSubmatch(line); len(m) == 2 {
		v, _ := strconv.ParseFloat(m[1], 64)
		return v
	}
	return 0
}

func formatLatency(lat float64) string {
	if lat <= 0 {
		return "-"
	}
	return fmt.Sprintf("%.1f ms", lat)
}

func extractSpeedNodeName(line string) string {
	if strings.Contains(line, "|") {
		parts := strings.Split(line, "|")
		for _, p := range parts {
			t := strings.TrimSpace(p)
			if t != "" && !speedUnitRe.MatchString(t) {
				return t
			}
		}
	}
	loc := speedUnitRe.FindStringIndex(line)
	if loc != nil && loc[0] > 0 {
		cand := strings.TrimSpace(line[:loc[0]])
		if cand != "" {
			return cand
		}
	}
	return "测速节点"
}

var capRe = regexp.MustCompile(`(?i)([0-9]+(?:\.[0-9]+)?)\s*(TiB|GiB|MiB|KiB|TB|GB|MB|KB)`)

func parseCapacityMiB(raw string) float64 {
	matches := capRe.FindAllStringSubmatch(raw, -1)
	if len(matches) == 0 {
		return 0
	}
	last := matches[len(matches)-1]
	v, err := strconv.ParseFloat(last[1], 64)
	if err != nil {
		return 0
	}
	switch strings.ToUpper(last[2]) {
	case "TIB", "TB":
		return v * 1024 * 1024
	case "GIB", "GB":
		return v * 1024
	case "KIB", "KB":
		return v / 1024.0
	default:
		return v
	}
}

func hasLetterOrCJK(s string) bool {
	for _, r := range s {
		if (r >= 'a' && r <= 'z') || (r >= 'A' && r <= 'Z') || (r >= 0x4e00 && r <= 0x9fff) {
			return true
		}
	}
	return false
}

func appendUnique(list []string, items ...string) []string {
	for _, it := range items {
		exists := false
		for _, cur := range list {
			if cur == it {
				exists = true
				break
			}
		}
		if !exists {
			list = append(list, it)
		}
	}
	return list
}

func appendMax(list []string, item string, limit int) []string {
	if len(list) >= limit {
		return list
	}
	return appendUnique(list, item)
}

func clampInt(v, lo, hi int) int {
	if v < lo {
		return lo
	}
	if v > hi {
		return hi
	}
	return v
}

func maxInt(a, b int) int {
	if a > b {
		return a
	}
	return b
}

func minInt(a, b int) int {
	if a < b {
		return a
	}
	return b
}

func maxFloat(a, b float64) float64 {
	if a > b {
		return a
	}
	return b
}

func defaultStr(s, fallback string) string {
	if strings.TrimSpace(s) == "" {
		return fallback
	}
	return s
}
