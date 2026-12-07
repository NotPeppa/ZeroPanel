package fw

import "testing"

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
-A INPUT -p tcp -m tcp --dport 61977 -m comment --comment "SSH Custom" -j ACCEPT
-A INPUT -s 198.51.100.8/32 -j DROP
`)
	if len(iptRules) != 2 {
		t.Fatalf("expected 2 iptables rules, got %d: %+v", len(iptRules), iptRules)
	}
	if iptRules[0].Spec.PortRange != "61977" || iptRules[0].Remark != "SSH Custom" {
		t.Fatalf("unexpected iptRules[0]: %+v", iptRules[0])
	}
	if iptRules[1].Spec.SourceIP != "198.51.100.8" || iptRules[1].Spec.Action != "drop" {
		t.Fatalf("unexpected iptRules[1]: %+v", iptRules[1])
	}
}
