package netopt

import (
	"strings"
	"testing"
)

func TestBuildTargetSysctlMapFixesAllBbrShFlaws(t *testing.T) {
	const gib = 1024 * 1024 * 1024

	// 1. Small 1 GiB VPS -> must cap buffer at 16 MB, conntrack at 65536, preserve spaces in multi-value tuples,
	// protect ports < 10240, and NEVER override net.ipv4.tcp_mem!
	smallOpt := NormalizeApplyOptions(ApplyOptions{
		Profile:         "cross_border",
		FastOpen:        1,
		EnableConntrack: true,
		EnableLimits:    true,
	}, 1*gib, []string{"cubic", "bbr"})

	_, smallKV := BuildTargetSysctlMap(smallOpt, 1*gib)

	if _, exists := smallKV["net.ipv4.tcp_mem"]; exists {
		t.Fatalf("net.ipv4.tcp_mem must NEVER be overridden with hardcoded page limits")
	}
	if smallKV["net.core.default_qdisc"] != "fq" || smallKV["net.ipv4.tcp_congestion_control"] != "bbr" {
		t.Fatalf("expected BBR + fq, got cc=%q qdisc=%q", smallKV["net.ipv4.tcp_congestion_control"], smallKV["net.core.default_qdisc"])
	}
	if smallKV["net.ipv4.tcp_rmem"] != "4096 87380 16777216" {
		t.Fatalf("expected space-separated 16MB tcp_rmem for 1GiB VPS, got %q", smallKV["net.ipv4.tcp_rmem"])
	}
	if smallKV["net.ipv4.ip_local_port_range"] != "10240 65535" {
		t.Fatalf("expected safe ephemeral port range '10240 65535', got %q", smallKV["net.ipv4.ip_local_port_range"])
	}
	if smallKV["net.netfilter.nf_conntrack_max"] != "65536" {
		t.Fatalf("expected 65536 conntrack cap on 1GiB VPS, got %q", smallKV["net.netfilter.nf_conntrack_max"])
	}
	if smallKV["net.ipv4.tcp_fastopen"] != "1" {
		t.Fatalf("expected safe client-only TFO=1 default, got %q", smallKV["net.ipv4.tcp_fastopen"])
	}

	// 2. High-RAM 16 GiB Server with high_concurrency profile -> scales tw_buckets to 262144 (never shrinking to 20000!)
	// and scales cross_border buffer to 64 MB.
	highConcOpt := NormalizeApplyOptions(ApplyOptions{
		Profile:         "high_concurrency",
		EnableConntrack: true,
		EnableLimits:    true,
	}, 16*gib, []string{"cubic", "bbr"})
	keys, highKV := BuildTargetSysctlMap(highConcOpt, 16*gib)

	if highKV["net.ipv4.tcp_max_tw_buckets"] != "262144" {
		t.Fatalf("expected 262144 tw_buckets on 16GiB host, got %q", highKV["net.ipv4.tcp_max_tw_buckets"])
	}
	if highKV["net.netfilter.nf_conntrack_max"] != "524288" {
		t.Fatalf("expected 524288 conntrack on 16GiB host, got %q", highKV["net.netfilter.nf_conntrack_max"])
	}

	rendered := buildSysctlFileContent(highConcOpt, keys, highKV)
	if !strings.Contains(rendered, "net.ipv4.ip_local_port_range = 10240 65535") {
		t.Fatalf("rendered sysctl conf lost internal space in multi-value tuple:\n%s", rendered)
	}

	// 3. Reject unsafe custom override on net.ipv4.tcp_mem
	unsafeOpt := NormalizeApplyOptions(ApplyOptions{
		Profile: "custom",
		CustomOverrides: map[string]string{
			"net.ipv4.tcp_mem": "786432 1048576 26777216",
		},
	}, 2*gib, []string{"bbr"})
	_, unsafeKV := BuildTargetSysctlMap(unsafeOpt, 2*gib)
	if _, exists := unsafeKV["net.ipv4.tcp_mem"]; exists {
		t.Fatalf("expected net.ipv4.tcp_mem custom override to be blocked")
	}

	// 4. Reject newline / arbitrary kernel module injection in CongestionCtrl & Qdisc
	injOpt := NormalizeApplyOptions(ApplyOptions{
		Profile:        "custom",
		CongestionCtrl: "bbr\nmalicious_mod",
		Qdisc:          "fq\nrootkit_mod",
	}, 2*gib, []string{"cubic", "bbr"})
	if injOpt.CongestionCtrl != "bbr" || injOpt.Qdisc != "fq" {
		t.Fatalf("expected injected CC/Qdisc to be sanitized to bbr/fq, got cc=%q qdisc=%q", injOpt.CongestionCtrl, injOpt.Qdisc)
	}
}
