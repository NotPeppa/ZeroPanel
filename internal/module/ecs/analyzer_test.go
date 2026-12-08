package ecs

import (
	"strings"
	"testing"
)

func TestAnalyzeReportPremiumKVMNode(t *testing.T) {
	sample := "\x1b[32m---------------------基础信息查询---------------------\x1b[0m\n" +
		"CPU 型号          : AMD EPYC 9654 96-Core Processor\n" +
		"CPU 核心数        : 4 Virtual CPU(s)\n" +
		"CPU 频率          : 2400.000 MHz\n" +
		"CPU 缓存          : L1: 256 KB / L2: 4 MB / L3: 32 MB\n" +
		"AES-NI指令集      : ✓ Enabled\n" +
		"VM-x/AMD-V支持    : ✓ Enabled\n" +
		"内存              : 612.40 MiB / 4.00 GiB\n" +
		"Swap              : 0 KiB / 1.00 GiB\n" +
		"硬盘空间          : 8.20 GiB / 80.00 GiB\n" +
		"系统              : Debian GNU/Linux 13 (trixie) (x86_64)\n" +
		"内核              : 6.12.6-amd64\n" +
		"TCP 加速方式      : bbr\n" +
		"虚拟化架构        : KVM\n" +
		"NAT类型           : Full Cone\n" +
		"IPv4 ASN          : AS4809 China Telecom Next Carrier Network\n" +
		"IPv4 位置         : Hong Kong / HK\n" +
		"---------------------CPU 测试--通过sysbench测试---------------------\n" +
		"1 线程测试(单核)得分:    3680 Scores\n" +
		"4 线程测试(多核)得分:    13820 Scores\n" +
		"---------------------内存测试--通过stream测试---------------------\n" +
		"单线程读测试      : 38420.50 MB/s\n" +
		"单线程写测试      : 26110.20 MB/s\n" +
		"---------------------硬盘测试--通过fio测试---------------------\n" +
		"测试路径          | 块大小 | 读测试(IOPS)       | 写测试(IOPS)       | 总和(IOPS)\n" +
		"/root             | 4k     | 58.40 MB/s(14.6k)  | 58.60 MB/s(14.6k)  | 117.00 MB/s(29.2k)\n" +
		"/root             | 64k    | 620.10 MB/s(9.6k)  | 623.40 MB/s(9.7k)  | 1.21 GB/s(19.3k)\n" +
		"/root             | 1m     | 1.45 GB/s(1.4k)    | 1.52 GB/s(1.5k)    | 2.97 GB/s(2.9k)\n" +
		"-------------------流媒体平台及游戏区域限制测试-------------------\n" +
		"  - Netflix                 : YES (原生解锁 / Region: HK)\n" +
		"  - Disney+                 : YES (Region: HK)\n" +
		"  - YouTube                 : YES (Region: HK)\n" +
		"  - TikTok                  : YES (Region: SG)\n" +
		"  - ChatGPT                 : YES (Region: US)\n" +
		"  - Claude                  : YES\n" +
		"  - Bilibili                : Originals Only\n" +
		"---------------------IP质量检测---------------------\n" +
		"IP类型            : 商业宽带 (ISP)\n" +
		"Scamalytics 欺诈得分: 8\n" +
		"Google 搜索验证    : 正常 (无需人机验证)\n" +
		"Spamhaus 黑名单   : 无黑名单记录 (Clean)\n" +
		"---------------------邮件端口检测---------------------\n" +
		"Local Port 25     : Yes\n" +
		"Gmail             : Yes\n" +
		"Outlook           : Yes\n" +
		"-------------------三网回程路由检测-------------------\n" +
		"广州电信          : 59.43 CN2 GIA 精品网直连\n" +
		"上海联通          : AS9929 联通精品工业网直连\n" +
		"深圳移动          : AS58807 CMIN2 移动精品网\n" +
		"-------------------三网测速-------------------\n" +
		"节点名称          | 上传速度    | 下载速度    | 延迟\n" +
		"广州电信 5G       | 512.4 Mbps  | 680.2 Mbps  | 11.4 ms\n" +
		"上海联通          | 485.0 Mbps  | 640.0 Mbps  | 28.2 ms\n" +
		"短链分享: https://paste.spiritlhl.net/#/show/abc123xyz\n"

	res := AnalyzeReport(sample)

	if res.Grade != "S" || res.OverallScore < 88 {
		t.Fatalf("expected S grade (>=88) for flagship node, got grade=%s score=%d", res.Grade, res.OverallScore)
	}
	if res.Hardware.SingleScore != 3680 || res.Hardware.MultiScore != 13820 {
		t.Fatalf("unexpected CPU scores: single=%d multi=%d", res.Hardware.SingleScore, res.Hardware.MultiScore)
	}
	if res.Storage.DiskTier != "企业级 NVMe SSD" || res.Storage.Rand4KMBs < 100 {
		t.Fatalf("expected NVMe tier and 4K >= 100 MB/s, got tier=%s 4k=%.2f", res.Storage.DiskTier, res.Storage.Rand4KMBs)
	}
	if res.Unlock.UnlockedCount < 6 || res.Unlock.PartialCount != 1 {
		t.Fatalf("unexpected unlock counts: unlocked=%d partial=%d items=%+v", res.Unlock.UnlockedCount, res.Unlock.PartialCount, res.Unlock.Items)
	}
	if res.Security.FraudScore == nil || *res.Security.FraudScore != 8 {
		t.Fatalf("expected fraud score 8, got %+v", res.Security.FraudScore)
	}
	if res.Security.Port25Open == nil || !*res.Security.Port25Open {
		t.Fatalf("expected port 25 open, got %+v", res.Security.Port25Open)
	}
	if res.Network.RouteTier != "三网精品优化回程" || len(res.Network.Carriers) != 3 {
		t.Fatalf("expected 3 premium carriers, got tier=%s carriers=%+v", res.Network.RouteTier, res.Network.Carriers)
	}
	if res.Network.PeakDownMbps < 680 || res.ShareURL != "https://paste.spiritlhl.net/#/show/abc123xyz" {
		t.Fatalf("unexpected speed/shareURL: down=%.1f url=%q", res.Network.PeakDownMbps, res.ShareURL)
	}
}

func TestAnalyzeReportBudgetConstrainedNodeWarnings(t *testing.T) {
	sample := `
------基础信息查询------
CPU 型号: Intel Xeon E5-2620 v2
CPU 核心数: 1
AES-NI指令集: Disabled
内存: 420 MiB / 980 MiB
Swap: 0 MiB / 0 MiB
TCP 加速方式: cubic
虚拟化架构: LXC
------CPU 测试------
1 线程测试(单核)得分: 480 Scores
------硬盘测试------
dd 顺序读写测试: 45.0 MB/s
------IP质量检测------
欺诈得分: 82
Spamhaus 黑名单: Listed
------邮件端口检测------
Local Port 25: Blocked
Gmail: No
------三网回程路由------
北京电信: 202.97 163 绕美线路
北京联通: AS4837 绕欧
`
	res := AnalyzeReport(sample)

	if res.OverallScore >= 70 {
		t.Fatalf("expected low score (<70) for constrained LXC HDD high-fraud node, got %d (%s)", res.OverallScore, res.Grade)
	}
	joinedWarnings := strings.Join(res.Warnings, " | ")
	for _, expectedKw := range []string{"LXC", "AES-NI", "Swap", "82/100"} {
		if !strings.Contains(joinedWarnings, expectedKw) {
			t.Fatalf("expected warning mentioning %q, got warnings: %s", expectedKw, joinedWarnings)
		}
	}
	joinedRecs := strings.Join(res.Recommendations, " | ")
	if !strings.Contains(joinedRecs, "BBR") || !strings.Contains(joinedRecs, "25 端口") {
		t.Fatalf("expected BBR and Port 25 recommendations, got: %s", joinedRecs)
	}
}

func TestAnalyzeClassicSpiritLHLSShellEditionReport(t *testing.T) {
	classicReport := `测评频道: https://t.me/+UHVoo2U4VyA5NTQ1
VPS融合怪版本：2026.11.29
Shell项目地址：https://github.com/spiritLHLS/ecs
Go项目地址 [推荐]：https://github.com/oneclickvirt/ecs
---------------------基础信息查询--感谢所有开源项目----------------------
 CPU 型号          : Intel(R) Xeon(R) Platinum 8268 CPU @ 2.90GHz
 CPU 核心数        : 4
 CPU 频率          : 2893.186 MHz
 CPU 缓存          : L1: 128.00 KB / L2: 4.00 MB / L3: 143.00 MB
 AES-NI指令集      : ✔ Enabled
 VM-x/AMD-V支持    : ✔ Enabled
 内存              : 229.61 MiB / 7.73 GiB
 Swap              : [ no swap partition or swap file detected ]
 硬盘空间          : 707.93 MiB / 97.87 GiB
 系统              : Debian GNU/Linux 13 (trixie) (x86_64)
 内核              : 6.12.117+deb13-cloud-amd64
 TCP加速方式       : cubic
 虚拟化架构        : KVM
 IPV4 ASN          : AS215030 Budankailu Namrata Patra trading as AspireHosting
 IPV4 位置         : Miami / Florida / US
------------------------CPU测试--通过sysbench测试-------------------------
 -> CPU 测试中 (Fast Mode, 1-Pass @ 5sec)
 1 线程测试(单核)得分: 		1151 Scores
 4 线程测试(多核)得分: 		4505 Scores
--------------------内存测试--感谢lemonbench开源----------------------------
 单线程读测试:		22438.84 MB/s
 单线程写测试:		16518.58 MB/s
--------------------磁盘dd读写测试--感谢lemonbench开源--------------------
 -> 磁盘IO测试中 (4K Block/1M Block, Direct Mode)
 测试操作		写速度					读速度
 100MB-4K Block		835 MB/s (203.92 K IOPS, 0.13s)		2.7 GB/s (670.15 K IOPS, 0.04s)
 1GB-1M Block		1.6 GB/s (1536 IOPS, 0.65s)		6.5 GB/s (6198 IOPS, 0.16s)
----------------------磁盘fio读写测试--感谢yabs开源-----------------------
Block Size | 4k            (IOPS) | 64k           (IOPS)
  ------   | ---            ----  | ----           ----
Read       | 256.20 MB/s  (62.5k) | 1.33 GB/s    (20.3k)
Write      | 256.87 MB/s  (62.7k) | 1.33 GB/s    (20.4k)
Total      | 513.07 MB/s (125.2k) | 2.66 GB/s    (40.7k)
           |                      |
Block Size | 512k          (IOPS) | 1m            (IOPS)
  ------   | ---            ----  | ----           ----
Read       | 1.33 GB/s     (2.5k) | 2.25 GB/s     (2.1k)
Write      | 1.40 GB/s     (2.6k) | 2.40 GB/s     (2.2k)
Total      | 2.74 GB/s     (5.2k) | 4.65 GB/s     (4.4k)
正在并发测试中，大概2~3分钟无输出，请耐心等待。。。
---------------流媒体解锁--感谢oneclickvirt/UnlockTests测试----------------
 ===========[ IPV4 跨国平台 ]============
 Amazon Prime Video        YES (Region: US)
 ChatGPT                   YES (Region: US)
 Claude                    Banned
 DeepSeek                  YES (Region: US)
 Disney+                   YES (Region: US)
 Gemini                    YES (Region: IN)
 Netflix                   YES (Region: US)
 Perplexity AI             Banned
 Spotify Registration      YES (Region: US)
 Steam Store               YES (Community Available) (Region: US)
 TikTok                    YES (Region: TTP)
 YouTube Region            YES (Region: IN)
 ===========[ IPV6 跨国平台 ]============
 Amazon Prime Video        N/A (No IPv6 Support)
 ChatGPT                   YES (Region: US)
 Claude                    Banned
---------------------TikTok解锁--感谢lmc999的源脚本---------------------
 Tiktok Region:		Failed
-------------IP质量检测--基于oneclickvirt/securityCheck使用--------------
IPV4:
欺诈得分(越低越好): 0 [1]
滥用得分(越低越好): 0 [3]
流量占比: 真人(越高越好)13% [I] 机器人(越低越好)86% [I]
无害记录数: 0 [2]  恶意记录数: 0 [2]  可疑记录数: 0 [2]  无记录数: 92 [2]
使用类型: business [9] hosting [0 3 7 C]
DNS-黑名单: 301(Total_Check) 0(Clean) 0(Blacklisted) 0(Other)
Google搜索可行性：NO
------------邮件端口检测--基于oneclickvirt/portchecker开源------------
 LocalPort     25:-- 465:-- 110:-- 995:-- 143:-- 993:--
 QQ            OK      OK      OK      OK      OK      OK      OK      OK
 Gmail         OK      OK      OK      OK      TO      OK      ER      OK
 Outlook       OK      TO      OK      TO      OK      OK      OK      OK
 Yahoo         TO      TO      TO      OK      TO      OK      TO      OK
-------------上游及三网回程--基于oneclickvirt/backtrace开源--------------
国家: US 城市: Miami 服务商: AS215030 Budankailu Namrata Patra trading as AspireHosting
北京电信v4 219.141.140.10           电信163    [普通线路]
北京移动v4 221.179.155.161          移动CMIN2  [精品线路]
上海电信v4 202.96.209.133           电信163    [普通线路]
广州电信v4 58.60.188.222            电信163    [普通线路]
广州联通v4 210.21.196.6             联通4837   [普通线路]
广州移动v4 120.196.165.24           移动CMI    [普通线路]
成都移动v4 211.137.96.205           移动CMI    [普通线路]
上海电信v6 240e:e1:aa00:4000::24    电信CN2GIA [精品线路]
----------------------回程路由--基于nexttrace开源-----------------------
广州电信 58.60.188.222
1.32 ms 	AS174 [COGENT-BONE] 美国 佛罗里达州 迈阿密 cogentco.com
246.40 ms 	AS4134 [CHINANET-GD] 中国 广东 深圳 en.chinatelecom.com.cn 电信
广州联通 210.21.196.6
1.53 ms 	AS174 [COGENT-BONE] 美国 佛罗里达州 迈阿密 cogentco.com
287.06 ms 	AS17623 中国 广东 深圳 宝安区 chinaunicom.cn 联通
广州移动 120.196.165.24
1.42 ms 	AS174 [COGENT-BONE] 美国 佛罗里达州 迈阿密 cogentco.com
108.51 ms 	AS58453 [CMI-INT] 英国 英格兰 伦敦 cmi.chinamobile.com 移动
310.67 ms 	AS56040 [APNIC-AP] 中国 广东 深圳 gd.10086.cn 移动
---------------------自动更新测速节点列表--本脚本原创----------------------
位置		 上传速度	 下载速度	 延迟
Speedtest.net	 1097.44Mbps	 936.86Mbps	 1.19ms
法兰克福	 140.17Mbps	 65.51Mbps	 245.87ms
------------------------------------------------------------------------
 总共花费      : 2 分 1 秒
------------------------------------------------------------------------`

	res := AnalyzeReport(classicReport)

	if res.ElapsedSec != 121 {
		t.Fatalf("expected ElapsedSec=121, got %d", res.ElapsedSec)
	}
	if !res.Storage.Tested || res.Storage.DiskTier != "企业级 NVMe SSD" {
		t.Fatalf("expected FIO NVMe storage parsed, got tested=%v tier=%q", res.Storage.Tested, res.Storage.DiskTier)
	}
	if len(res.Storage.Metrics) != 4 || res.Storage.Rand4KMBs < 513 || res.Storage.Rand4KIOPS < 125000 || res.Storage.SeqPeakMBs < 4700 {
		t.Fatalf("unexpected FIO metrics: 4k=%.2fMB/s (%.0f IOPS), peak=%.2fMB/s, metrics=%+v",
			res.Storage.Rand4KMBs, res.Storage.Rand4KIOPS, res.Storage.SeqPeakMBs, res.Storage.Metrics)
	}
	if !strings.Contains(res.Storage.DDSummary, "6.50 GB/s") {
		t.Fatalf("expected DD summary to capture 6.50 GB/s read, got %q", res.Storage.DDSummary)
	}
	if !res.Unlock.Tested || res.Unlock.UnlockedCount < 8 || res.Unlock.BlockedCount < 2 {
		t.Fatalf("unexpected unlock parse: unlocked=%d partial=%d blocked=%d items=%+v",
			res.Unlock.UnlockedCount, res.Unlock.PartialCount, res.Unlock.BlockedCount, res.Unlock.Items)
	}
	if res.Security.FraudScore == nil || *res.Security.FraudScore != 0 {
		t.Fatalf("expected FraudScore=0, got %+v", res.Security.FraudScore)
	}
	if res.Security.BotTrafficPct == nil || *res.Security.BotTrafficPct != 86 {
		t.Fatalf("expected BotTrafficPct=86, got %+v", res.Security.BotTrafficPct)
	}
	if res.Security.BlacklistClean == nil || !*res.Security.BlacklistClean {
		t.Fatalf("expected BlacklistClean=true, got %+v", res.Security.BlacklistClean)
	}
	if res.Security.GoogleOK == nil || *res.Security.GoogleOK {
		t.Fatalf("expected GoogleOK=false, got %+v", res.Security.GoogleOK)
	}
	if res.Security.Port25Open == nil || !*res.Security.Port25Open {
		t.Fatalf("expected Port25Open=true (Gmail/Outlook/QQ OK), got %+v (%s)", res.Security.Port25Open, res.Security.Port25Summary)
	}
	if !strings.Contains(res.Network.UpstreamTransit, "AS174 Cogent") {
		t.Fatalf("expected AS174 Cogent upstream transit, got %q", res.Network.UpstreamTransit)
	}
	if res.Network.ChinaLatencyMs < 240 || res.Network.PeakUpMbps < 1090 {
		t.Fatalf("expected ChinaLatencyMs>=240 and PeakUpMbps>=1090, got lat=%.1f up=%.1f", res.Network.ChinaLatencyMs, res.Network.PeakUpMbps)
	}
}

func TestAnalyzeGoECSV0229TorontoReport(t *testing.T) {
	v0229Report := `---------------------------------VPS融合怪测试----------------------------------
 版本：v0.2.29
----------------------------------系统基础信息----------------------------------
 CPU 型号            : AMD EPYC 7551P 32-Core Processor @ 1996.249 MHz
 CPU 数量            : 4 Virtual CPU(s)
 AES-NI              : ✔️ Enabled
 VM-x/AMD-V/Hyper-V  : ✔️ Enabled
 内存                : 650.48 MB / 7.76 GB
 虚拟内存 Swap       : [ no swap partition or swap file detected ]
 硬盘空间            : 2.70 GB / 79.78 GB [3.4%] /dev/vda1 - /
 系统                : debian 13.8 [x86_64]
 内核                : 6.12.117+deb13-cloud-amd64
 虚拟化架构          : KVM
 NAT类型             : Full Cone
 TCP加速/队列        : cubic / fq_codel
 IPV4 ASN            : AS399275 Solid Systems LLC
 IPV4 Location       : Toronto / Ontario / Canada
----------------------------CPU测试-通过sysbench测试----------------------------
 1 线程测试(单核)得分: 1301.48
 4 线程测试(多核)得分: 3697.03
----------------------------内存测试-通过stream测试-----------------------------
 Function    Best Rate MB/s  Avg time     Min time     Max time
 Copy:           13130.8     0.012979     0.012185     0.014070
 Scale:          10651.9     0.016077     0.015021     0.017573
 Add:            11802.3     0.022284     0.020335     0.023828
 Triad:          11273.5     0.022332     0.021289     0.027137
------------------------------硬盘测试-通过fio测试------------------------------
 测试路径         块大小       读测试(IOPS)            写测试(IOPS)            总和(IOPS)
 /                 4k        103.26 MB/s(25.8k)      103.53 MB/s(25.9k)      206.80 MB/s(51.7k)
 /                 64k       848.88 MB/s(13.3k)      853.35 MB/s(13.3k)      1.70 GB/s(26.6k)
 /                 512k      1.36 GB/s(2654)         1.43 GB/s(2795)         2.79 GB/s(5449)
 /                 1m        2.02 GB/s(1972)         2.15 GB/s(2103)         4.17 GB/s(4075)
----------------------------------跨国平台解锁----------------------------------
-----------------------------------IP质量检测-----------------------------------
 IPV4:
 欺诈得分(越低越好): 100 [1]
 滥用得分(越低越好): 0 [3]
 流量占比: 真人(越高越好)13% [I] 机器人(越低越好)86% [I]
 使用类型: hosting [0 3 7 C] business [8]
 DNS-黑名单: 301(Total_Check) 192(Clean) 6(Blacklisted) 103(Other)
----------------------------------邮件端口检测----------------------------------
 Platform  SMTP  SMTPS POP3  POP3S IMAP  IMAPS
 LocalPort ✔     ✔     ✔     ✔     ✔     ✔
 QQ        ✘     ✘     ✔     ✔     ✔     ✔
 Gmail     ✘     ✘     ✘     ✔     ✘     ✔
 Outlook   ✘     ✘     ✔     ✔     ✔     ✔
 ProtonMail✘     ✘     ✘     ✘     ✘     ✘
-------------------------------上游及回程线路检测-------------------------------
 北京移动v4 221.179.155.161 移动CMI    [普通线路]
 上海电信v4 202.96.209.133  电信163    [普通线路]
 上海联通v4 210.22.97.1     联通4837   [普通线路]
 广州电信v4 58.60.188.222   电信163    [普通线路]
 广州联通v4 210.21.196.6    联通4837   [普通线路]
 广州移动v4 120.196.165.24  移动CMI    [普通线路]
--------------------------------三网回程路由检测--------------------------------
 广州电信 - ICMP v4 - traceroute to 58.60.188.222, 30 hops max, 52 byte packets
 21.74 ms     AS399275   *                  加拿大, 安大略省, 多伦多, Solid Systems LLC
 0.89 ms      AS6461     [ABOVENET-6]       美国, 德克萨斯, 圣安东尼奥, zayo.com
 236.86 ms    AS134774   [CHINANET-GD]      中国, 广东, 深圳, chinatelecom.cn  电信
 广州联通 - ICMP v4 - traceroute to 210.21.196.6, 30 hops max, 52 byte packets
 21.74 ms     AS399275   *                  加拿大, 安大略省, 多伦多, Solid Systems LLC
 13.50 ms     AS1299     [ARELION-NET]      美国, 伊利诺伊, 芝加哥, arelion.com
 229.02 ms    AS17623    *                  中国, 广东, 深圳, chinaunicom.cn  联通
 广州移动 - ICMP v4 - traceroute to 120.196.165.24, 30 hops max, 52 byte packets
 21.94 ms     AS399275   *                  加拿大, 安大略省, 多伦多, Solid Systems LLC
 5.49 ms      AS1299     [ARELION-NET]      荷兰, 北荷兰省, 阿姆斯特丹, arelion.com
 229.58 ms    AS56040    [APNIC-AP]         中国, 广东, 深圳, gd.10086.cn  移动
-----------------------------------PING值检测-----------------------------------
 电信武汉             213 | 电信山东             219 | 电信上海             221 |
 电信北京            9999 | 电信吉林            9999 | 移动海南             232 |
 移动广东            9999 | 联通太原市           242 | 联通北京            9999 |
----------------------------------就近节点测速----------------------------------
 位置            上传速度        下载速度        延迟            丢包率
 Speedtest.net   1010.68 Mbps    609.66 Mbps     61.200967ms     0.00%
 联通Beijing     9.24 Mbps       127.53 Mbps     464.80 ms       N/A
 电信Shanghai    7.21 Mbps       109.35 Mbps     441.47 ms       N/A
 移动Nanjing     10.01 Mbps      104.83 Mbps     448.94 ms       N/A
--------------------------------------------------------------------------------
 花费          : 4 分 33 秒
--------------------------------------------------------------------------------`

	res := AnalyzeReport(v0229Report)

	if res.ElapsedSec != 273 {
		t.Fatalf("expected ElapsedSec=273 (4m33s), got %d", res.ElapsedSec)
	}
	if res.Hardware.CPUCores != "4 Virtual CPU(s)" || res.Hardware.Location != "Toronto / Ontario / Canada" {
		t.Fatalf("expected CPUCores and IPV4 Location parsed, got cores=%q loc=%q", res.Hardware.CPUCores, res.Hardware.Location)
	}
	if res.Hardware.MemReadMBs < 13100 || res.Hardware.MemWriteMBs < 11200 {
		t.Fatalf("expected STREAM Copy/Triad MB/s parsed, got read=%.1f write=%.1f", res.Hardware.MemReadMBs, res.Hardware.MemWriteMBs)
	}
	if !res.Storage.Tested || len(res.Storage.Metrics) != 4 || res.Storage.Rand4KMBs < 206 || res.Storage.Rand4KIOPS < 51000 || res.Storage.SeqPeakMBs < 4200 {
		t.Fatalf("expected whitespace FIO 4 rows parsed, got tested=%v 4k=%.2fMB/s (%.0f IOPS) peak=%.1f metrics=%+v",
			res.Storage.Tested, res.Storage.Rand4KMBs, res.Storage.Rand4KIOPS, res.Storage.SeqPeakMBs, res.Storage.Metrics)
	}
	if res.Security.Port25Open == nil || *res.Security.Port25Open {
		t.Fatalf("expected Port25Open=false for ✘ SMTP matrix, got %+v", res.Security.Port25Open)
	}
	if res.Security.BlacklistClean == nil || *res.Security.BlacklistClean {
		t.Fatalf("expected BlacklistClean=false for 6(Blacklisted), got %+v", res.Security.BlacklistClean)
	}
	if !strings.Contains(res.Network.UpstreamTransit, "AS6461 Zayo") || !strings.Contains(res.Network.UpstreamTransit, "AS1299 Arelion") {
		t.Fatalf("expected Zayo & Arelion transits, got %q", res.Network.UpstreamTransit)
	}
	if res.Network.ChinaLatencyMs < 225 || res.Network.ChinaUpPeakMbps < 9.5 || res.Network.ChinaUpPeakMbps > 11 || res.Network.ChinaPingLossPct < 30 {
		t.Fatalf("unexpected China metrics: lat=%.1f chinaUp=%.2f pingLoss=%d%%",
			res.Network.ChinaLatencyMs, res.Network.ChinaUpPeakMbps, res.Network.ChinaPingLossPct)
	}
	if len(res.Network.PingNodes) != 9 || res.Network.ChinaPingAvgMs != 225 {
		t.Fatalf("expected 9 parsed ping nodes with avg 225ms, got len=%d avg=%d nodes=%+v",
			len(res.Network.PingNodes), res.Network.ChinaPingAvgMs, res.Network.PingNodes)
	}
}

func TestAnalyzeNationwidePingMatrixAndProvinceMapping(t *testing.T) {
	rawPingPaste := `
电信天津             81 | 电信海南             85 | 电信福建             87 |
电信辽宁             90 | 电信山东             91 | 电信新疆             97 |
电信江西             98 | 电信云南             99 | 电信上海            101 |
电信内蒙古          101 | 电信浙江            103 | 电信重庆            104 |
电信湖北            104 | 电信贵州            114 | 电信四川            117 |
电信宁夏            118 | 电信南京            118 | 电信江苏            119 |
电信西藏            124 | 电信甘肃            124 | 电信武汉            187 |
电信山西            195 | 电信广东            200 | 电信安徽            204 |
电信广西壮族        207 | 电信河南            208 | 电信黑龙江          210 |
电信青海            213 | 电信Suzhou5G       9999 | 电信Zhenjiang5G    9999 |
电信北京           9999 | 电信吉林           9999 | 电信宁波           9999 |
电信成都           9999 | 电信扬州           9999 | 电信杭州           9999 |
电信河北           9999 | 电信湖南           9999 | 电信苏州           9999 |
电信陕西           9999 |
移动山东             46 | 移动福建             66 | 移动广西壮族         73 |
移动贵州             73 | 移动北京             78 | 移动海南             79 |
移动重庆             96 | 移动成都            100 | 移动吉林            106 |
移动陕西            115 | 移动Suzhou         9999 | 移动福州           9999 |
联通上海5G           85 | 联通太原市          242 |
`
	res := AnalyzeReport(rawPingPaste)
	if !res.Network.Tested {
		t.Fatalf("expected Network.Tested=true for standalone Ping matrix paste")
	}
	if len(res.Network.PingNodes) != 54 {
		t.Fatalf("expected 54 Ping nodes parsed, got %d", len(res.Network.PingNodes))
	}

	byName := make(map[string]PingNodeItem, len(res.Network.PingNodes))
	for _, n := range res.Network.PingNodes {
		byName[n.Name] = n
	}

	cases := []struct {
		name     string
		carrier  string
		province string
		region   string
		latency  int
		timeout  bool
	}{
		{"电信天津", "中国电信", "天津", "华北地区", 81, false},
		{"电信内蒙古", "中国电信", "内蒙古", "华北地区", 101, false},
		{"电信武汉", "中国电信", "湖北", "华中地区", 187, false},
		{"电信广西壮族", "中国电信", "广西", "华南地区", 207, false},
		{"电信黑龙江", "中国电信", "黑龙江", "东北地区", 210, false},
		{"电信Suzhou5G", "中国电信", "江苏", "华东地区", 9999, true},
		{"电信Zhenjiang5G", "中国电信", "江苏", "华东地区", 9999, true},
		{"电信宁波", "中国电信", "浙江", "华东地区", 9999, true},
		{"移动山东", "中国移动", "山东", "华东地区", 46, false},
		{"移动成都", "中国移动", "四川", "西南地区", 100, false},
		{"移动陕西", "中国移动", "陕西", "西北地区", 115, false},
		{"移动Suzhou", "中国移动", "江苏", "华东地区", 9999, true},
		{"移动福州", "中国移动", "福建", "华东地区", 9999, true},
		{"联通上海5G", "中国联通", "上海", "华东地区", 85, false},
		{"联通太原市", "中国联通", "山西", "华北地区", 242, false},
	}

	for _, tc := range cases {
		got, ok := byName[tc.name]
		if !ok {
			t.Fatalf("missing node %q in parsed output", tc.name)
		}
		if got.Carrier != tc.carrier || got.Province != tc.province || got.Region != tc.region || got.LatencyMs != tc.latency || got.Timeout != tc.timeout {
			t.Fatalf("node %q mismatch: got %+v, want carrier=%s prov=%s reg=%s lat=%d timeout=%v",
				tc.name, got, tc.carrier, tc.province, tc.region, tc.latency, tc.timeout)
		}
	}
}
