package fw

import (
	"testing"

	"github.com/NotPeppa/ZeroPanel/internal/system"
)

func TestParseUFWStatus(t *testing.T) {
	sample := `Status: active

To                         Action      From
--                         ------      ----
61977/tcp                  ALLOW       Anywhere                   # Custom SSH
80/tcp                     ALLOW       Anywhere
443                        ALLOW       Anywhere
8000:8010/udp              ALLOW       Anywhere
3306/tcp                   ALLOW       192.168.1.0/24
Anywhere                   DENY        203.0.113.99
Nginx Full                 ALLOW       Anywhere
61977/tcp (v6)             ALLOW       Anywhere (v6)              # Custom SSH
443 (v6)                   ALLOW       Anywhere (v6)
`
	rules := ParseUFWStatus(sample, nil)
	if len(rules) != 7 {
		t.Fatalf("expected 7 deduplicated rules, got %d: %+v", len(rules), rules)
	}

	if rules[0].Spec.PortRange != "61977" || rules[0].Spec.Proto != "tcp" || rules[0].Remark != "Custom SSH" {
		t.Fatalf("unexpected rule[0]: %+v", rules[0])
	}
	if rules[2].Spec.PortRange != "443" || rules[2].Spec.Proto != "tcp+udp" {
		t.Fatalf("expected bare 443 to parse as tcp+udp, got %+v", rules[2])
	}
	if rules[3].Spec.PortRange != "8000-8010" || rules[3].Spec.Proto != "udp" {
		t.Fatalf("expected 8000-8010/udp, got %+v", rules[3])
	}
	if rules[4].Spec.PortRange != "3306" || rules[4].Spec.SourceIP != "192.168.1.0/24" {
		t.Fatalf("expected scoped 3306 rule, got %+v", rules[4])
	}
	if rules[5].Spec.RuleType != "ip" || rules[5].Spec.Action != "drop" || rules[5].Spec.SourceIP != "203.0.113.99" {
		t.Fatalf("expected IP drop rule, got %+v", rules[5])
	}
}

func TestParseFirewalldNftablesAndIptables(t *testing.T) {
	fwRules := ParseFirewalldOutput(
		"9800/tcp 8080-8090/udp",
		"ssh https dhcpv6-client",
		`rule family="ipv4" source address="198.51.100.7" drop`,
	)
	if len(fwRules) != 5 {
		t.Fatalf("expected 5 firewalld rules, got %d: %+v", len(fwRules), fwRules)
	}

	nftRules := ParseNftablesRuleset(`
table inet filter {
	chain input {
		type filter hook input priority filter; policy drop;
		iif "lo" accept
		ct state established,related accept
		tcp dport { 22, 80, 443 } accept
		ip saddr 203.0.113.55 drop
	}
}
`)
	if len(nftRules) != 4 {
		t.Fatalf("expected 4 nftables rules, got %d: %+v", len(nftRules), nftRules)
	}

	iptRules := ParseIptablesInput(`-P INPUT ACCEPT
-A INPUT -i lo -j ACCEPT
-A INPUT -m conntrack --ctstate RELATED,ESTABLISHED -j ACCEPT
-A INPUT -p tcp -m state --state NEW -m tcp --dport 61977 -m comment --comment "SSH Custom" -j ACCEPT
-A INPUT -p tcp -m multiport --dports ssh,http-alt -j ACCEPT
-A INPUT -s 127.0.0.0/8 ! -i lo -j DROP
-A INPUT -s 198.51.100.8/32 -j DROP
`)
	if len(iptRules) != 4 {
		t.Fatalf("expected 4 iptables rules (including --state NEW and symbolic multiport), got %d: %+v", len(iptRules), iptRules)
	}
	if iptRules[0].Spec.PortRange != "61977" || iptRules[0].Remark != "SSH Custom" {
		t.Fatalf("unexpected iptRules[0]: %+v", iptRules[0])
	}
	if iptRules[1].Spec.PortRange != "22" || iptRules[2].Spec.PortRange != "8080" {
		t.Fatalf("expected symbolic ssh/http-alt resolution, got %+v / %+v", iptRules[1], iptRules[2])
	}
	if iptRules[3].Spec.SourceIP != "198.51.100.8" || iptRules[3].Spec.Action != "drop" {
		t.Fatalf("unexpected iptRules[3]: %+v", iptRules[3])
	}
}

func TestParseNftablesRealWorldComplexRuleset(t *testing.T) {
	raw := `
table ip nat {
	chain INPUT {
		type nat hook input priority 100; policy accept;
	}
	chain PREROUTING {
		type nat hook prerouting priority dstnat; policy accept;
		tcp dport 9999 dnat to 172.17.0.2:80
	}
}

table ip filter {
	chain INPUT {
		type filter hook input priority filter; policy accept;
		ct state related,established counter packets 8421 bytes 1293812 accept
		meta l4proto icmp counter packets 4 bytes 248 accept
		iifname "lo" counter packets 12 bytes 920 accept
		ip saddr 127.0.0.0/8 counter drop
		iifname != "tailscale0" ip saddr 100.64.0.0/10 drop
		meta l4proto tcp ct state new tcp dport ssh counter packets 3 bytes 180 accept
		counter packets 192 bytes 9812 reject with icmp type host-prohibited
	}
	chain FORWARD {
		type filter hook forward priority filter; policy drop;
		tcp dport 33060 accept
	}
}

table inet firewall {
	set tcp_allow {
		type inet_service
		flags interval
		elements = {
			http,
			https,
			8000-8010
		}
	}
	set ban_v4 {
		type ipv4_addr
		flags dynamic,timeout
		elements = { 198.51.100.22 timeout 1h expires 42m10s, 203.0.113.0/24 comment "scanner" }
	}
	set proto_ports {
		type inet_proto . inet_service
		elements = { tcp . 8443, udp . 8443 }
	}

	chain input {
		type filter hook input priority 0; policy drop;
		ct state vmap { established : accept, related : accept, invalid : drop }
		iifname "lo" accept
		ip6 saddr ::1 drop
		ip saddr 10.0.0.0/8 icmp type echo-request accept
		ip saddr @ban_v4 drop
		tcp dport @tcp_allow ct state new accept
		meta l4proto . th dport @proto_ports accept
		meta l4proto { tcp, udp } th dport 53 accept comment "DNS Server"
		tcp dport vmap { 9800 : counter packets 10 bytes 600 accept, 3306 : jump db_in, 6379 : drop }
		jump extra_in
	}

	chain db_in {
		ip saddr { 10.0.0.5, 192.168.10.0/24 } accept comment "Internal MySQL"
	}

	chain extra_in {
		ip6 saddr 2001:db8::/32 udp dport 51820 accept comment "WireGuard v6"
	}
}
`
	if pol := DetectNftablesInputPolicy(raw); pol != "drop" {
		t.Fatalf("expected effective input policy 'drop', got %q", pol)
	}

	rules := ParseNftablesRuleset(raw)

	lookup := make(map[string]DiscoveredRule, len(rules))
	for _, r := range rules {
		key := r.Spec.RuleType + "|" + r.Spec.Action + "|" + r.Spec.Proto + "|" + r.Spec.PortRange + "|" + r.Spec.SourceIP
		lookup[key] = r
	}

	mustExist := []struct {
		key        string
		wantRemark string
	}{
		{"port|allow|tcp|22|", ""},
		{"ip|drop|tcp||198.51.100.22", ""},
		{"ip|drop|tcp||203.0.113.0/24", ""},
		{"port|allow|tcp|80|", ""},
		{"port|allow|tcp|443|", ""},
		{"port|allow|tcp|8000-8010|", ""},
		{"port|allow|tcp|8443|", ""},
		{"port|allow|udp|8443|", ""},
		{"port|allow|tcp+udp|53|", "DNS Server"},
		{"port|allow|tcp|9800|", ""},
		{"port|allow|tcp|3306|10.0.0.5", "Internal MySQL"},
		{"port|allow|tcp|3306|192.168.10.0/24", "Internal MySQL"},
		{"port|drop|tcp|6379|", ""},
		{"port|allow|udp|51820|2001:db8::/32", "WireGuard v6"},
	}
	for _, tc := range mustExist {
		got, ok := lookup[tc.key]
		if !ok {
			t.Fatalf("missing expected rule %q; discovered=%+v", tc.key, rules)
		}
		if tc.wantRemark != "" && got.Remark != tc.wantRemark {
			t.Fatalf("rule %q remark=%q, want %q", tc.key, got.Remark, tc.wantRemark)
		}
	}

	mustNotExist := []string{
		"port|allow|tcp|33060|",         // FORWARD chain must never be imported
		"port|allow|tcp|9999|",          // NAT PREROUTING must never be imported
		"ip|drop|tcp||127.0.0.0/8",      // loopback anti-spoof drop must never be imported
		"ip|drop|tcp||::1",              // IPv6 loopback anti-spoof drop must never be imported
		"ip|drop|tcp||100.64.0.0/10",    // Tailscale `iifname !=` rule must never be widened to global drop
		"ip|allow|tcp||10.0.0.0/8",      // ICMP echo-request rule must never become full IP allow
		"port|allow|tcp|3306|",          // Scoped MySQL rule must never widen to 0.0.0.0/0
	}
	for _, badKey := range mustNotExist {
		if got, exists := lookup[badKey]; exists {
			t.Fatalf("unexpectedly imported unsafe/non-input rule %q: %+v", badKey, got)
		}
	}
}

func TestFindStandaloneNftRuleHandles(t *testing.T) {
	rawHandles := `
table inet filter { # handle 2
	chain input { # handle 1
		type filter hook input priority filter; policy drop;
		tcp dport { 22, 80, 8080 } accept # handle 5
		meta l4proto tcp ct state new tcp dport 9090 accept # handle 11
		ip saddr 198.51.100.99 drop # handle 14
	}
	chain forward { # handle 2
		type filter hook forward priority filter; policy drop;
		tcp dport 9090 accept # handle 21
	}
}
`
	// Multi-port set handle 5 MUST NOT be matched when deleting port 8080 alone
	setRefs := FindStandaloneNftRuleHandles(rawHandles, system.FirewallRuleSpec{
		RuleType:  "port",
		Action:    "allow",
		Proto:     "tcp",
		PortRange: "8080",
	})
	if len(setRefs) != 0 {
		t.Fatalf("expected 0 handles for composite set port 8080, got %+v", setRefs)
	}

	// Standalone port 9090 in `input` (handle 11) MUST match, while `forward` (handle 21) MUST NOT match
	portRefs := FindStandaloneNftRuleHandles(rawHandles, system.FirewallRuleSpec{
		RuleType:  "port",
		Action:    "allow",
		Proto:     "tcp",
		PortRange: "9090",
	})
	if len(portRefs) != 1 || portRefs[0].Handle != "11" || portRefs[0].Table != "filter" || portRefs[0].Chain != "input" {
		t.Fatalf("expected handle 11 in inet filter/input, got %+v", portRefs)
	}

	ipRefs := FindStandaloneNftRuleHandles(rawHandles, system.FirewallRuleSpec{
		RuleType: "ip",
		Action:   "drop",
		SourceIP: "198.51.100.99",
	})
	if len(ipRefs) != 1 || ipRefs[0].Handle != "14" {
		t.Fatalf("expected handle 14 for IP drop rule, got %+v", ipRefs)
	}
}
