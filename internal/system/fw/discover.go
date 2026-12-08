package fw

import (
	"bufio"
	"context"
	"fmt"
	"net"
	"os"
	"path/filepath"
	"regexp"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/NotPeppa/ZeroPanel/internal/system"
	sysExec "github.com/NotPeppa/ZeroPanel/internal/system/exec"
)

// DiscoveredRule represents an active inbound rule parsed from the host's live firewall backend.
type DiscoveredRule struct {
	Spec   system.FirewallRuleSpec
	Remark string
}

const maxExpandedNamedSetElements = 128

var (
	ufwStatusLineRe  = regexp.MustCompile(`^(.+?)\s{2,}(ALLOW IN|ALLOW|DENY IN|DENY|REJECT IN|REJECT|LIMIT IN|LIMIT)\s{2,}(.+)$`)
	ufwPortProtoRe   = regexp.MustCompile(`^([0-9,:]+)(?:/(tcp|udp))?$`)
	fwRichFamilyRe   = regexp.MustCompile(`source\s+address="([^"]+)"`)
	fwRichPortRe     = regexp.MustCompile(`port\s+port="([^"]+)"\s+protocol="(tcp|udp)"`)
	nftZpCommentRe   = regexp.MustCompile(`comment\s+"zp:(port|ip):(allow|drop):(tcp|udp|ip):([^:"]+):([^"]+)"`)
	nftUserCommentRe = regexp.MustCompile(`\bcomment\s+"([^"]*)"`)
	nftQuotedRe      = regexp.MustCompile(`"[^"]*"`)

	nftHookTypeRe   = regexp.MustCompile(`\btype\s+([a-z0-9_]+)\s+hook\s+([a-z0-9_]+)\b`)
	nftPolicyRe     = regexp.MustCompile(`\bpolicy\s+(accept|drop)\b`)
	nftLoopbackRe   = regexp.MustCompile(`\biif(?:name)?\s*(?:==\s*)?"?lo"?\b`)
	nftOifRe        = regexp.MustCompile(`\boif(?:name)?\b`)
	nftCtStateRe    = regexp.MustCompile(`\bct\s+state\s+(?:vmap\s*)?(\{[^}]*\}|[^\s;]+)`)
	nftL4ProtoSetRe = regexp.MustCompile(`\b(?:meta\s+)?l4proto\s*(?:==\s*)?\{\s*([^}]+)\s*\}`)
	nftL4ProtoOneRe = regexp.MustCompile(`\b(?:(?:meta\s+)?l4proto|ip\s+protocol|ip6\s+nexthdr)\s*(?:==\s*)?([a-z0-9_-]+)\b`)

	nftSaddrVmapRe   = regexp.MustCompile(`\bip6?\s+saddr\s+vmap\s*\{\s*([^}]+)\s*\}`)
	nftSaddrSetRe    = regexp.MustCompile(`\bip6?\s+saddr\s*(?:==\s*)?\{\s*([^}]+)\s*\}`)
	nftSaddrNamedRe  = regexp.MustCompile(`\bip6?\s+saddr\s*(?:==\s*)?@([A-Za-z0-9_.-]+)`)
	nftSaddrSingleRe = regexp.MustCompile(`\bip6?\s+saddr\s*(?:==\s*)?([^\s;{,@]+)`)

	nftConcatVmapRe  = regexp.MustCompile(`\b(?:meta\s+)?l4proto\s*\.\s*(?:th\s+dport|@th,16,16)\s+vmap\s*\{\s*([^}]+)\s*\}`)
	nftConcatSetRe   = regexp.MustCompile(`\b(?:meta\s+)?l4proto\s*\.\s*(?:th\s+dport|@th,16,16)\s*(?:==\s*)?\{\s*([^}]+)\s*\}`)
	nftConcatNamedRe = regexp.MustCompile(`\b(?:meta\s+)?l4proto\s*\.\s*(?:th\s+dport|@th,16,16)\s*(?:==\s*)?@([A-Za-z0-9_.-]+)`)

	nftDportVmapRe   = regexp.MustCompile(`\b(?:(tcp|udp|th)\s+dport|(@th,16,16))\s+vmap\s*\{\s*([^}]+)\s*\}`)
	nftDportSetRe    = regexp.MustCompile(`\b(?:(tcp|udp|th)\s+dport|(@th,16,16))\s*(?:==\s*)?\{\s*([^}]+)\s*\}`)
	nftDportNamedRe  = regexp.MustCompile(`\b(?:(tcp|udp|th)\s+dport|(@th,16,16))\s*(?:==\s*)?@([A-Za-z0-9_.-]+)`)
	nftDportSingleRe = regexp.MustCompile(`\b(?:(tcp|udp|th)\s+dport|(@th,16,16))\s*(?:==\s*)?([A-Za-z0-9_.:-]+)`)

	nftSportRe   = regexp.MustCompile(`\b(?:tcp|udp|th)\s+sport\b`)
	nftIcmpRe    = regexp.MustCompile(`\b(?:icmp|icmpv6|ipv6-icmp|igmp)\b`)
	nftJumpRe    = regexp.MustCompile(`\b(?:jump|goto)\s+([A-Za-z0-9_.-]+)\b`)
	nftVerdictRe = regexp.MustCompile(`\b(accept|drop|reject)\b`)

	wellKnownServices = map[string][]struct {
		portRange string
		proto     string
	}{
		"ssh":            {{portRange: "22", proto: "tcp"}},
		"openssh":        {{portRange: "22", proto: "tcp"}},
		"http":           {{portRange: "80", proto: "tcp"}},
		"www":            {{portRange: "80", proto: "tcp"}},
		"www-http":       {{portRange: "80", proto: "tcp"}},
		"nginx http":     {{portRange: "80", proto: "tcp"}},
		"https":          {{portRange: "443", proto: "tcp"}},
		"www secure":     {{portRange: "443", proto: "tcp"}},
		"nginx https":    {{portRange: "443", proto: "tcp"}},
		"nginx full":     {{portRange: "80", proto: "tcp"}, {portRange: "443", proto: "tcp"}},
		"www full":       {{portRange: "80", proto: "tcp"}, {portRange: "443", proto: "tcp"}},
		"apache":         {{portRange: "80", proto: "tcp"}},
		"apache full":    {{portRange: "80", proto: "tcp"}, {portRange: "443", proto: "tcp"}},
		"http-alt":       {{portRange: "8080", proto: "tcp"}},
		"webcache":       {{portRange: "8080", proto: "tcp"}},
		"https-alt":      {{portRange: "8443", proto: "tcp"}},
		"dns":            {{portRange: "53", proto: "tcp+udp"}},
		"domain":         {{portRange: "53", proto: "tcp+udp"}},
		"domain-s":       {{portRange: "853", proto: "tcp+udp"}},
		"ntp":            {{portRange: "123", proto: "udp"}},
		"ftp":            {{portRange: "21", proto: "tcp"}},
		"ftp-data":       {{portRange: "20", proto: "tcp"}},
		"telnet":         {{portRange: "23", proto: "tcp"}},
		"smtp":           {{portRange: "25", proto: "tcp"}},
		"smtps":          {{portRange: "465", proto: "tcp"}},
		"urd":            {{portRange: "465", proto: "tcp"}},
		"submission":     {{portRange: "587", proto: "tcp"}},
		"submissions":    {{portRange: "465", proto: "tcp"}},
		"imap":           {{portRange: "143", proto: "tcp"}},
		"imap2":          {{portRange: "143", proto: "tcp"}},
		"imaps":          {{portRange: "993", proto: "tcp"}},
		"pop3":           {{portRange: "110", proto: "tcp"}},
		"pop3s":          {{portRange: "995", proto: "tcp"}},
		"mysql":          {{portRange: "3306", proto: "tcp"}},
		"postgresql":     {{portRange: "5432", proto: "tcp"}},
		"redis":          {{portRange: "6379", proto: "tcp"}},
		"mongodb":        {{portRange: "27017", proto: "tcp"}},
		"cockpit":        {{portRange: "9090", proto: "tcp"}},
		"socks":          {{portRange: "1080", proto: "tcp"}},
		"openvpn":        {{portRange: "1194", proto: "udp"}},
		"ipsec-nat-t":   {{portRange: "4500", proto: "udp"}},
		"isakmp":        {{portRange: "500", proto: "udp"}},
		"ms-wbt-server": {{portRange: "3389", proto: "tcp"}},
		"rdp":            {{portRange: "3389", proto: "tcp"}},
		"microsoft-ds":   {{portRange: "445", proto: "tcp"}},
		"netbios-ssn":    {{portRange: "139", proto: "tcp"}},
		"netbios-ns":     {{portRange: "137", proto: "udp"}},
		"netbios-dgm":    {{portRange: "138", proto: "udp"}},
		"ldap":           {{portRange: "389", proto: "tcp"}},
		"ldaps":          {{portRange: "636", proto: "tcp"}},
		"kerberos":       {{portRange: "88", proto: "tcp+udp"}},
		"snmp":           {{portRange: "161", proto: "udp"}},
		"bgp":            {{portRange: "179", proto: "tcp"}},
		"squid":          {{portRange: "3128", proto: "tcp"}},
		"git":            {{portRange: "9418", proto: "tcp"}},
	}

	etcServicesOnce sync.Once
	etcServicesMap  map[string]string
)

// DiscoverLiveRules inspects the currently active OS firewall backend and returns normalized inbound rules.
func DiscoverLiveRules(ctx context.Context, backendName string, runner *sysExec.Runner) ([]DiscoveredRule, error) {
	rules, _, err := DiscoverLiveRulesWithPolicy(ctx, backendName, runner)
	return rules, err
}

// DiscoverLiveRulesWithPolicy returns normalized inbound rules together with the detected inbound default policy ("accept" | "drop" | "")
// in a single command pass.
func DiscoverLiveRulesWithPolicy(ctx context.Context, backendName string, runner *sysExec.Runner) ([]DiscoveredRule, string, error) {
	if runner == nil {
		runner = sysExec.NewRunner(nil)
	}
	switch strings.ToLower(strings.TrimSpace(backendName)) {
	case "ufw":
		bin, ok := lookBin("ufw")
		if !ok {
			return nil, "", nil
		}
		res, err := runner.Run(ctx, 8*time.Second, bin, "status", "verbose")
		if err != nil {
			res, err = runner.Run(ctx, 8*time.Second, bin, "status")
			if err != nil {
				return nil, "", err
			}
		}
		policy := ""
		lower := strings.ToLower(res.Stdout)
		if strings.Contains(lower, "default: deny (incoming)") || strings.Contains(lower, "default: reject (incoming)") {
			policy = "drop"
		} else if strings.Contains(lower, "default: allow (incoming)") {
			policy = "accept"
		}
		appProfiles := loadUFWAppProfiles("/etc/ufw/applications.d")
		return ParseUFWStatus(res.Stdout, appProfiles), policy, nil

	case "firewalld":
		bin, ok := lookBin("firewall-cmd")
		if !ok {
			return nil, "", nil
		}
		portsOut, _ := runner.Run(ctx, 8*time.Second, bin, "--list-ports")
		svcsOut, _ := runner.Run(ctx, 8*time.Second, bin, "--list-services")
		richOut, _ := runner.Run(ctx, 8*time.Second, bin, "--list-rich-rules")
		var pStr, sStr, rStr string
		if portsOut != nil {
			pStr = portsOut.Stdout
		}
		if svcsOut != nil {
			sStr = svcsOut.Stdout
		}
		if richOut != nil {
			rStr = richOut.Stdout
		}
		return ParseFirewalldOutput(pStr, sStr, rStr), "drop", nil

	case "nftables":
		bin, ok := lookBin("nft")
		if !ok {
			return nil, "", nil
		}
		rawNft, nftErr := dumpNftRuleset(ctx, runner, bin)
		var merged []DiscoveredRule
		seen := make(map[string]struct{})
		appendUnique := func(items []DiscoveredRule) {
			for _, it := range items {
				key := fmt.Sprintf("%s|%s|%s|%s|%s", it.Spec.RuleType, it.Spec.Action, it.Spec.Proto, it.Spec.PortRange, it.Spec.SourceIP)
				if _, exists := seen[key]; exists {
					continue
				}
				seen[key] = struct{}{}
				merged = append(merged, it)
			}
		}

		policy := ""
		if strings.TrimSpace(rawNft) != "" {
			policy = DetectNftablesInputPolicy(rawNft)
			appendUnique(ParseNftablesRuleset(rawNft))
		}
		// Also inspect iptables / ip6tables INPUT chains so opaque `iptables-nft` xtables rules
		// (such as `xt match "multiport"`) or coexisting iptables rules on Debian/Ubuntu/RHEL are never missed.
		for _, iptCmd := range []string{"iptables", "ip6tables"} {
			if iptBin, okIpt := lookBin(iptCmd); okIpt {
				if iptRes, errIpt := runner.Run(ctx, 5*time.Second, iptBin, "-S"); errIpt == nil && iptRes != nil {
					if policy == "" {
						policy = detectIptablesInputPolicy(iptRes.Stdout)
					}
					appendUnique(ParseIptablesInput(iptRes.Stdout))
				}
			}
		}
		if len(merged) == 0 && nftErr != nil {
			return nil, policy, nftErr
		}
		return merged, policy, nil

	case "iptables":
		bin, ok := lookBin("iptables")
		if !ok {
			return nil, "", nil
		}
		res, err := runner.Run(ctx, 8*time.Second, bin, "-S")
		if err != nil {
			res, err = runner.Run(ctx, 8*time.Second, bin, "-S", "INPUT")
			if err != nil {
				return nil, "", err
			}
		}
		policy := detectIptablesInputPolicy(res.Stdout)
		merged := ParseIptablesInput(res.Stdout)
		if ip6Bin, ok6 := lookBin("ip6tables"); ok6 {
			if res6, err6 := runner.Run(ctx, 5*time.Second, ip6Bin, "-S"); err6 == nil && res6 != nil {
				seen := make(map[string]struct{}, len(merged))
				for _, it := range merged {
					seen[fmt.Sprintf("%s|%s|%s|%s|%s", it.Spec.RuleType, it.Spec.Action, it.Spec.Proto, it.Spec.PortRange, it.Spec.SourceIP)] = struct{}{}
				}
				for _, it := range ParseIptablesInput(res6.Stdout) {
					k := fmt.Sprintf("%s|%s|%s|%s|%s", it.Spec.RuleType, it.Spec.Action, it.Spec.Proto, it.Spec.PortRange, it.Spec.SourceIP)
					if _, exists := seen[k]; !exists {
						seen[k] = struct{}{}
						merged = append(merged, it)
					}
				}
			}
		}
		return merged, policy, nil

	default:
		return nil, "", nil
	}
}

func detectIptablesInputPolicy(raw string) string {
	for _, line := range strings.Split(raw, "\n") {
		line = strings.TrimSpace(line)
		if strings.HasPrefix(line, "-P INPUT ") {
			if strings.Contains(line, "DROP") || strings.Contains(line, "REJECT") {
				return "drop"
			}
			if strings.Contains(line, "ACCEPT") {
				return "accept"
			}
		}
	}
	return ""
}

// ReadRawRuleset returns the human-readable active OS firewall ruleset text and detected inbound default policy ("accept" | "drop" | "").
func ReadRawRuleset(ctx context.Context, backendName string, runner *sysExec.Runner) (string, string, error) {
	if runner == nil {
		runner = sysExec.NewRunner(nil)
	}
	switch strings.ToLower(strings.TrimSpace(backendName)) {
	case "nftables":
		bin, ok := lookBin("nft")
		if !ok {
			return "", "", nil
		}
		raw, err := dumpNftRuleset(ctx, runner, bin)
		if strings.TrimSpace(raw) == "" && err != nil {
			return "", "", err
		}
		policy := DetectNftablesInputPolicy(raw)
		return raw, policy, nil

	case "ufw":
		bin, ok := lookBin("ufw")
		if !ok {
			return "", "", nil
		}
		res, err := runner.Run(ctx, 8*time.Second, bin, "status", "verbose")
		if err != nil {
			return "", "", err
		}
		policy := ""
		lower := strings.ToLower(res.Stdout)
		if strings.Contains(lower, "default: deny (incoming)") || strings.Contains(lower, "default: reject (incoming)") {
			policy = "drop"
		} else if strings.Contains(lower, "default: allow (incoming)") {
			policy = "accept"
		}
		return res.Stdout, policy, nil

	case "firewalld":
		bin, ok := lookBin("firewall-cmd")
		if !ok {
			return "", "", nil
		}
		res, err := runner.Run(ctx, 8*time.Second, bin, "--list-all")
		if err != nil {
			return "", "", err
		}
		return res.Stdout, "drop", nil

	case "iptables":
		bin, ok := lookBin("iptables")
		if !ok {
			return "", "", nil
		}
		res, err := runner.Run(ctx, 8*time.Second, bin, "-S")
		if err != nil {
			return "", "", err
		}
		policy := ""
		for _, line := range strings.Split(res.Stdout, "\n") {
			line = strings.TrimSpace(line)
			if strings.HasPrefix(line, "-P INPUT ") {
				if strings.Contains(line, "DROP") || strings.Contains(line, "REJECT") {
					policy = "drop"
				} else if strings.Contains(line, "ACCEPT") {
					policy = "accept"
				}
				break
			}
		}
		out := res.Stdout
		if ip6Bin, ok6 := lookBin("ip6tables"); ok6 {
			if res6, err6 := runner.Run(ctx, 5*time.Second, ip6Bin, "-S"); err6 == nil && res6 != nil && strings.TrimSpace(res6.Stdout) != "" {
				out = strings.TrimSpace(out) + "\n\n# --- ip6tables -S ---\n" + res6.Stdout
			}
		}
		return out, policy, nil

	default:
		return "", "", nil
	}
}

// dumpNftRuleset dumps the active nftables ruleset, falling back to table-by-table listing if a single compat table errors out.
func dumpNftRuleset(ctx context.Context, runner *sysExec.Runner, nftBin string) (string, error) {
	res, err := runner.Run(ctx, 8*time.Second, nftBin, "list", "ruleset")
	if err == nil && res != nil {
		return res.Stdout, nil
	}
	var partial string
	if res != nil && strings.TrimSpace(res.Stdout) != "" {
		partial = res.Stdout
	}
	// Fallback: enumerate `nft list tables` and dump each table individually so one bad xtables-compat table never hides others.
	tblRes, tblErr := runner.Run(ctx, 5*time.Second, nftBin, "list", "tables")
	if tblErr != nil || tblRes == nil || strings.TrimSpace(tblRes.Stdout) == "" {
		return partial, err
	}
	var sb strings.Builder
	for _, line := range strings.Split(tblRes.Stdout, "\n") {
		fields := strings.Fields(strings.TrimSpace(line))
		// Format: `table <family> <name>`
		if len(fields) == 3 && fields[0] == "table" {
			if one, oneErr := runner.Run(ctx, 5*time.Second, nftBin, "list", "table", fields[1], fields[2]); oneErr == nil && one != nil {
				sb.WriteString(one.Stdout)
				if !strings.HasSuffix(one.Stdout, "\n") {
					sb.WriteByte('\n')
				}
			}
		}
	}
	if sb.Len() > 0 {
		return sb.String(), nil
	}
	return partial, err
}

// ParseUFWStatus parses `ufw status` output into normalized DiscoveredRule entries, deduplicating IPv4/(v6) pairs.
func ParseUFWStatus(raw string, appProfiles map[string][]struct{ portRange, proto string }) []DiscoveredRule {
	var out []DiscoveredRule
	seen := make(map[string]struct{})

	addUnique := func(spec system.FirewallRuleSpec, remark string) {
		key := fmt.Sprintf("%s|%s|%s|%s|%s", spec.RuleType, spec.Action, spec.Proto, spec.PortRange, spec.SourceIP)
		if _, exists := seen[key]; exists {
			return
		}
		seen[key] = struct{}{}
		out = append(out, DiscoveredRule{Spec: spec, Remark: remark})
	}

	inTable := false
	for _, rawLine := range strings.Split(raw, "\n") {
		line := strings.TrimSpace(rawLine)
		if line == "" {
			continue
		}
		if strings.HasPrefix(line, "--") {
			inTable = true
			continue
		}
		if !inTable {
			continue
		}

		// Extract optional trailing `# comment`
		comment := ""
		if hashIdx := strings.Index(line, " # "); hashIdx > 0 {
			comment = strings.TrimSpace(line[hashIdx+3:])
			line = strings.TrimSpace(line[:hashIdx])
		} else if hashIdx := strings.IndexByte(line, '#'); hashIdx > 0 {
			comment = strings.TrimSpace(line[hashIdx+1:])
			line = strings.TrimSpace(line[:hashIdx])
		}

		// Skip outbound rules (ALLOW OUT / DENY OUT / REJECT OUT)
		if strings.Contains(line, " OUT ") {
			continue
		}

		m := ufwStatusLineRe.FindStringSubmatch(line)
		if len(m) != 4 {
			continue
		}
		toCol := strings.TrimSpace(m[1])
		actCol := strings.TrimSpace(m[2])
		fromCol := strings.TrimSpace(m[3])

		// Strip `(v6)` marker and interface suffix (`on eth0`) from To/From
		toCol = strings.TrimSpace(strings.TrimSuffix(toCol, "(v6)"))
		if onIdx := strings.Index(toCol, " on "); onIdx > 0 {
			toCol = strings.TrimSpace(toCol[:onIdx])
		}
		fromCol = strings.TrimSpace(strings.TrimSuffix(fromCol, "(v6)"))
		if onIdx := strings.Index(fromCol, " on "); onIdx > 0 {
			fromCol = strings.TrimSpace(fromCol[:onIdx])
		}

		action := "allow"
		switch {
		case strings.HasPrefix(actCol, "DENY"), strings.HasPrefix(actCol, "REJECT"):
			action = "drop"
		case strings.HasPrefix(actCol, "LIMIT"):
			action = "allow"
			if comment == "" {
				comment = "UFW 限速放行 (LIMIT)"
			}
		}

		srcIP := ""
		if !strings.EqualFold(fromCol, "Anywhere") && fromCol != "" {
			srcIP = normalizeSourceIP(fromCol)
			if srcIP == "" {
				continue // unrecognized or loopback source token
			}
		}

		// Case 1: Pure IP rule (`Anywhere   ALLOW/DENY   1.2.3.4`)
		if strings.EqualFold(toCol, "Anywhere") {
			if srcIP == "" {
				continue
			}
			rem := comment
			if rem == "" {
				rem = "系统已有规则 (UFW)"
			}
			addUnique(system.FirewallRuleSpec{
				RuleType: "ip",
				Action:   action,
				Proto:    "tcp",
				SourceIP: srcIP,
			}, rem)
			continue
		}

		// Case 2: Numeric port / range / comma-list (`80/tcp`, `443`, `80,443/tcp`, `8000:8010/udp`)
		if pm := ufwPortProtoRe.FindStringSubmatch(toCol); len(pm) == 3 {
			proto := pm[2]
			if proto == "" {
				proto = "tcp+udp"
			}
			rem := comment
			if rem == "" {
				rem = "系统已有规则 (UFW)"
			}
			for _, part := range strings.Split(pm[1], ",") {
				pr := normalizePortRangeToken(part)
				if pr == "" {
					continue
				}
				addUnique(system.FirewallRuleSpec{
					RuleType:  "port",
					Action:    action,
					Proto:     proto,
					PortRange: pr,
					SourceIP:  srcIP,
				}, rem)
			}
			continue
		}

		// Case 3: UFW application profile or /etc/services name (`OpenSSH`, `Nginx Full`, etc.)
		lowerName := strings.ToLower(toCol)
		entries, ok := appProfiles[lowerName]
		if !ok {
			if wk, ok2 := wellKnownServices[lowerName]; ok2 {
				for _, item := range wk {
					entries = append(entries, struct{ portRange, proto string }{item.portRange, item.proto})
				}
				ok = true
			} else if p := lookupServicePort(lowerName, ""); p != "" {
				entries = append(entries, struct{ portRange, proto string }{p, "tcp"})
				ok = true
			}
		}
		if ok {
			rem := comment
			if rem == "" {
				rem = fmt.Sprintf("系统已有规则 (UFW: %s)", toCol)
			}
			for _, e := range entries {
				addUnique(system.FirewallRuleSpec{
					RuleType:  "port",
					Action:    action,
					Proto:     e.proto,
					PortRange: e.portRange,
					SourceIP:  srcIP,
				}, rem)
			}
		}
	}

	return out
}

// ParseFirewalldOutput parses `--list-ports`, `--list-services`, and `--list-rich-rules` outputs from firewalld.
func ParseFirewalldOutput(portsRaw, servicesRaw, richRaw string) []DiscoveredRule {
	var out []DiscoveredRule
	seen := make(map[string]struct{})
	addUnique := func(spec system.FirewallRuleSpec, remark string) {
		key := fmt.Sprintf("%s|%s|%s|%s|%s", spec.RuleType, spec.Action, spec.Proto, spec.PortRange, spec.SourceIP)
		if _, ok := seen[key]; ok {
			return
		}
		seen[key] = struct{}{}
		out = append(out, DiscoveredRule{Spec: spec, Remark: remark})
	}

	for _, tok := range strings.Fields(portsRaw) {
		parts := strings.SplitN(strings.TrimSpace(tok), "/", 2)
		if len(parts) != 2 {
			continue
		}
		proto, err := NormalizeProto(parts[1])
		if err != nil {
			continue
		}
		pr := resolvePortOrServiceToken(parts[0], proto)
		if pr == "" {
			continue
		}
		addUnique(system.FirewallRuleSpec{
			RuleType:  "port",
			Action:    "allow",
			Proto:     proto,
			PortRange: pr,
		}, "系统已有规则 (firewalld)")
	}

	for _, svc := range strings.Fields(servicesRaw) {
		lower := strings.ToLower(strings.TrimSpace(svc))
		if entries, ok := wellKnownServices[lower]; ok {
			for _, e := range entries {
				addUnique(system.FirewallRuleSpec{
					RuleType:  "port",
					Action:    "allow",
					Proto:     e.proto,
					PortRange: e.portRange,
				}, fmt.Sprintf("系统已有服务放行 (firewalld: %s)", svc))
			}
		}
	}

	for _, rawLine := range strings.Split(richRaw, "\n") {
		line := strings.TrimSpace(rawLine)
		if line == "" || !strings.HasPrefix(line, "rule ") {
			continue
		}
		action := ""
		switch {
		case strings.HasSuffix(line, " accept"):
			action = "allow"
		case strings.HasSuffix(line, " drop"), strings.HasSuffix(line, " reject"):
			action = "drop"
		default:
			continue
		}
		hasSourceAttr := strings.Contains(line, "source ")
		srcIP := ""
		if sm := fwRichFamilyRe.FindStringSubmatch(line); len(sm) == 2 {
			srcIP = normalizeSourceIP(sm[1])
		}
		if hasSourceAttr && srcIP == "" {
			continue
		}
		if pm := fwRichPortRe.FindStringSubmatch(line); len(pm) == 3 {
			pr := resolvePortOrServiceToken(pm[1], pm[2])
			if pr != "" {
				addUnique(system.FirewallRuleSpec{
					RuleType:  "port",
					Action:    action,
					Proto:     pm[2],
					PortRange: pr,
					SourceIP:  srcIP,
				}, "系统已有富规则 (firewalld)")
			}
		} else if srcIP != "" {
			addUnique(system.FirewallRuleSpec{
				RuleType: "ip",
				Action:   action,
				Proto:    "tcp",
				SourceIP: srcIP,
			}, "系统已有富规则 (firewalld)")
		}
	}

	return out
}

// --- nftables structured AST parser ---

type nftChainDef struct {
	name          string
	isInboundRoot bool
	policy        string // "accept" | "drop" | ""
	statements    []string
}

type nftTableDef struct {
	family string
	name   string
	sets   map[string][]string
	chains map[string]*nftChainDef
	order  []string
}

type nftInheritedCtx struct {
	proto  string   // "" | "tcp" | "udp" | "tcp+udp"
	ports  []string // normalized port ranges inherited from a jump condition
	srcIPs []string // normalized source IPs/CIDRs inherited from a jump condition
}

// DetectNftablesInputPolicy inspects `nft list ruleset` and reports the effective inbound base-chain default policy ("drop" or "accept").
func DetectNftablesInputPolicy(raw string) string {
	tables := parseNftTablesAST(raw)
	hasAccept := false
	for _, tbl := range tables {
		for _, cname := range tbl.order {
			ch := tbl.chains[cname]
			if !ch.isInboundRoot {
				continue
			}
			if ch.policy == "drop" {
				return "drop"
			}
			if ch.policy == "accept" {
				hasAccept = true
			}
		}
	}
	if hasAccept {
		return "accept"
	}
	return ""
}

// ParseNftablesRuleset extracts inbound filter rules from `nft list ruleset`, supporting:
// - `ct state new` / `ct state { new, untracked }` rules (while skipping baseline established/related/invalid plumbing)
// - `/etc/services` symbolic port names (`ssh`, `http`, `https`, `http-alt`, `domain`, etc.)
// - single-line & multi-line anonymous sets (`tcp dport { 22, 80, 443 }`) and named sets (`@allowed_ports`, `@blacklist`)
// - `meta l4proto { tcp, udp } th dport ...` and `meta l4proto . th dport { tcp . 22, udp . 53 }` concatenations
// - verdict maps (`tcp dport vmap { 22 : accept, 80 : jump web_in }`, `ip saddr vmap { ... }`)
// - modular sub-chains reachable via `jump` / `goto` from `type filter hook input` or `hook ingress` base chains
// - user rule comments (`comment "..."`)
func ParseNftablesRuleset(raw string) []DiscoveredRule {
	tables := parseNftTablesAST(raw)
	var out []DiscoveredRule
	seen := make(map[string]struct{})

	addUnique := func(spec system.FirewallRuleSpec, remark string) {
		if spec.RuleType == "port" && (spec.PortRange == "" || spec.Proto == "") {
			return
		}
		if spec.RuleType == "ip" && spec.SourceIP == "" {
			return
		}
		key := fmt.Sprintf("%s|%s|%s|%s|%s", spec.RuleType, spec.Action, spec.Proto, spec.PortRange, spec.SourceIP)
		if _, ok := seen[key]; ok {
			return
		}
		seen[key] = struct{}{}
		out = append(out, DiscoveredRule{Spec: spec, Remark: remark})
	}

	for _, tbl := range tables {
		for _, cname := range tbl.order {
			ch := tbl.chains[cname]
			if !ch.isInboundRoot {
				continue
			}
			visited := map[string]bool{cname: true}
			evalNftChain(tbl, ch, nftInheritedCtx{}, visited, addUnique)
		}
	}

	return out
}

func parseNftTablesAST(raw string) []*nftTableDef {
	clean := stripNftLineComments(raw)
	blocks := extractTopLevelBracedBlocks(clean)
	var tables []*nftTableDef

	for _, blk := range blocks {
		hdrFields := strings.Fields(blk.header)
		if len(hdrFields) < 2 || hdrFields[0] != "table" {
			continue
		}
		family := "ip"
		tname := hdrFields[1]
		if len(hdrFields) >= 3 {
			family = hdrFields[1]
			tname = hdrFields[2]
		}
		tbl := &nftTableDef{
			family: family,
			name:   tname,
			sets:   make(map[string][]string),
			chains: make(map[string]*nftChainDef),
		}

		innerBlocks := extractTopLevelBracedBlocks(blk.body)
		for _, ib := range innerBlocks {
			ih := strings.Fields(ib.header)
			if len(ih) < 2 {
				continue
			}
			kind, ident := ih[0], ih[1]
			switch kind {
			case "set", "map":
				elems := extractNftSetElements(ib.body)
				if len(elems) > 0 {
					tbl.sets[ident] = elems
				}
			case "chain":
				stmts := splitNftChainStatements(ib.body)
				ch := &nftChainDef{
					name:       ident,
					statements: stmts,
				}
				for _, st := range stmts {
					lowerSt := strings.ToLower(st)
					if hm := nftHookTypeRe.FindStringSubmatch(lowerSt); len(hm) == 3 {
						chainType, hookName := hm[1], hm[2]
						if chainType == "filter" && (hookName == "input" || hookName == "ingress") {
							ch.isInboundRoot = true
						}
					}
					if pm := nftPolicyRe.FindStringSubmatch(lowerSt); len(pm) == 2 {
						ch.policy = pm[1]
					}
				}
				if _, exists := tbl.chains[ident]; !exists {
					tbl.order = append(tbl.order, ident)
				}
				tbl.chains[ident] = ch
			}
		}
		tables = append(tables, tbl)
	}
	return tables
}

type bracedBlock struct {
	header string
	body   string
}

func stripNftLineComments(raw string) string {
	var sb strings.Builder
	sb.Grow(len(raw))
	for _, line := range strings.Split(raw, "\n") {
		inQuote := false
		cutIdx := -1
		for i := 0; i < len(line); i++ {
			c := line[i]
			if c == '"' && (i == 0 || line[i-1] != '\\') {
				inQuote = !inQuote
			} else if c == '#' && !inQuote {
				cutIdx = i
				break
			}
		}
		if cutIdx >= 0 {
			line = line[:cutIdx]
		}
		sb.WriteString(line)
		sb.WriteByte('\n')
	}
	return sb.String()
}

func extractTopLevelBracedBlocks(src string) []bracedBlock {
	var out []bracedBlock
	inQuote := false
	depth := 0
	hdrStart := 0
	bodyStart := 0

	for i := 0; i < len(src); i++ {
		c := src[i]
		if c == '"' && (i == 0 || src[i-1] != '\\') {
			inQuote = !inQuote
			continue
		}
		if inQuote {
			continue
		}
		switch c {
		case '{':
			if depth == 0 {
				bodyStart = i + 1
			}
			depth++
		case '}':
			if depth > 0 {
				depth--
				if depth == 0 {
					hdr := strings.TrimSpace(src[hdrStart:bodyStart-1])
					// Keep only the last logical line of header if non-block statements preceded this block
					if nl := strings.LastIndexAny(hdr, "\n;"); nl >= 0 {
						hdr = strings.TrimSpace(hdr[nl+1:])
					}
					body := src[bodyStart:i]
					out = append(out, bracedBlock{header: hdr, body: body})
					hdrStart = i + 1
				}
			}
		}
	}
	return out
}

func extractNftSetElements(setBody string) []string {
	idx := strings.Index(setBody, "elements")
	if idx < 0 {
		return nil
	}
	rest := setBody[idx+len("elements"):]
	openIdx := strings.IndexByte(rest, '{')
	if openIdx < 0 {
		return nil
	}
	inQuote := false
	depth := 0
	endIdx := -1
	for i := openIdx; i < len(rest); i++ {
		c := rest[i]
		if c == '"' && (i == 0 || rest[i-1] != '\\') {
			inQuote = !inQuote
			continue
		}
		if inQuote {
			continue
		}
		if c == '{' {
			depth++
		} else if c == '}' {
			depth--
			if depth == 0 {
				endIdx = i
				break
			}
		}
	}
	if endIdx <= openIdx {
		return nil
	}
	rawInner := rest[openIdx+1 : endIdx]
	return splitCommaElementsClean(rawInner)
}

func splitTopLevelCommas(inner string) []string {
	var parts []string
	var cur strings.Builder
	inQuote := false
	for i := 0; i < len(inner); i++ {
		c := inner[i]
		if c == '"' && (i == 0 || inner[i-1] != '\\') {
			inQuote = !inQuote
			cur.WriteByte(c)
			continue
		}
		if c == ',' && !inQuote {
			if s := strings.TrimSpace(cur.String()); s != "" {
				parts = append(parts, s)
			}
			cur.Reset()
			continue
		}
		if c == '\n' || c == '\r' || c == '\t' {
			cur.WriteByte(' ')
		} else {
			cur.WriteByte(c)
		}
	}
	if s := strings.TrimSpace(cur.String()); s != "" {
		parts = append(parts, s)
	}
	return parts
}

func splitCommaElementsClean(inner string) []string {
	rawParts := splitTopLevelCommas(inner)
	elems := make([]string, 0, len(rawParts))
	for _, p := range rawParts {
		if tok := cleanSetElementMetadata(p); tok != "" {
			elems = append(elems, tok)
		}
	}
	return elems
}

// cleanSetElementMetadata strips dynamic nftables element attributes (`timeout 1h`, `expires 42m`, `counter ...`, `comment "..."`).
func cleanSetElementMetadata(raw string) string {
	s := strings.TrimSpace(nftQuotedRe.ReplaceAllString(raw, " "))
	if s == "" {
		return ""
	}
	for _, kw := range []string{" timeout ", " expires ", " counter", " comment"} {
		lower := " " + strings.ToLower(s) + " "
		if idx := strings.Index(lower, kw); idx >= 0 {
			if idx <= 1 {
				return ""
			}
			s = strings.TrimSpace(s[:idx-1])
		}
	}
	return strings.TrimSpace(s)
}

func splitNftChainStatements(chainBody string) []string {
	var out []string
	var cur strings.Builder
	inQuote := false
	braceDepth := 0

	flush := func() {
		s := strings.Join(strings.Fields(cur.String()), " ")
		cur.Reset()
		if s != "" {
			out = append(out, s)
		}
	}

	for i := 0; i < len(chainBody); i++ {
		c := chainBody[i]
		if c == '"' && (i == 0 || chainBody[i-1] != '\\') {
			inQuote = !inQuote
			cur.WriteByte(c)
			continue
		}
		if !inQuote {
			switch c {
			case '{':
				braceDepth++
				cur.WriteByte(c)
				continue
			case '}':
				if braceDepth > 0 {
					braceDepth--
				}
				cur.WriteByte(c)
				continue
			case ';':
				if braceDepth == 0 {
					flush()
					continue
				}
			case '\n':
				if braceDepth == 0 {
					trimmed := strings.TrimRight(cur.String(), " \t\r")
					if strings.HasSuffix(trimmed, `\`) {
						cur.Reset()
						cur.WriteString(strings.TrimSuffix(trimmed, `\`))
						cur.WriteByte(' ')
						continue
					}
					flush()
					continue
				}
				cur.WriteByte(' ')
				continue
			}
		}
		cur.WriteByte(c)
	}
	flush()
	return out
}

func isOverlayInternalChain(chainName string) bool {
	lower := strings.ToLower(strings.TrimSpace(chainName))
	for _, prefix := range []string{"ts-", "cali-", "kube-", "cni-", "docker-isolation", "flannel-"} {
		if strings.HasPrefix(lower, prefix) {
			return true
		}
	}
	return false
}

func evalNftChain(
	tbl *nftTableDef,
	ch *nftChainDef,
	inherited nftInheritedCtx,
	visited map[string]bool,
	emit func(spec system.FirewallRuleSpec, remark string),
) {
	if ch == nil || isOverlayInternalChain(ch.name) {
		return
	}
	defaultRemark := fmt.Sprintf("系统已有规则 (nftables · %s %s/%s)", tbl.family, tbl.name, ch.name)
	if tbl.family == "inet" && tbl.name == "zeropanel" {
		defaultRemark = "系统已有规则 (NFTABLES)"
	}

	for _, rawStmt := range ch.statements {
		evalNftStatement(tbl, ch, rawStmt, defaultRemark, inherited, visited, emit)
	}
}

func evalNftStatement(
	tbl *nftTableDef,
	ch *nftChainDef,
	rawStmt string,
	defaultRemark string,
	inherited nftInheritedCtx,
	visited map[string]bool,
	emit func(spec system.FirewallRuleSpec, remark string),
) {
	// 1. Exact ZeroPanel-tagged rule (`comment "zp:..."`)
	if zm := nftZpCommentRe.FindStringSubmatch(rawStmt); len(zm) == 6 {
		rType, act, proto, pr, src := zm[1], zm[2], zm[3], zm[4], zm[5]
		if src == "any" {
			src = ""
		}
		if rType == "ip" {
			proto = "tcp"
			pr = ""
		}
		emit(system.FirewallRuleSpec{
			RuleType:  rType,
			Action:    act,
			Proto:     proto,
			PortRange: pr,
			SourceIP:  src,
		}, "系统已有规则 (NFTABLES)")
		return
	}

	// 2. Skip base chain header / policy declarations
	if nftHookTypeRe.MatchString(strings.ToLower(rawStmt)) || strings.HasPrefix(strings.ToLower(rawStmt), "policy ") {
		return
	}

	// 3. Extract optional user `comment "..."` before stripping quoted literals
	userComment := ""
	if cm := nftUserCommentRe.FindStringSubmatch(rawStmt); len(cm) == 2 {
		userComment = strings.TrimSpace(cm[1])
	}
	remark := userComment
	if remark == "" {
		remark = defaultRemark
	}

	// 4. Skip loopback / outbound-interface / negated (`!=`) expressions
	if nftLoopbackRe.MatchString(rawStmt) || nftOifRe.MatchString(rawStmt) {
		return
	}
	stmt := nftQuotedRe.ReplaceAllString(rawStmt, `""`)
	if strings.Contains(stmt, "!=") {
		return
	}

	// 5. Filter conntrack plumbing: skip ONLY when `ct state` does NOT match `new` or `untracked`
	if ctm := nftCtStateRe.FindStringSubmatch(strings.ToLower(stmt)); len(ctm) == 2 {
		stateExpr := ctm[1]
		if !strings.Contains(stateExpr, "new") && !strings.Contains(stateExpr, "untracked") {
			return
		}
	}

	// 6. Check IP saddr Verdict Map (`ip saddr vmap { 1.2.3.4 : drop, 5.6.7.8 : accept }`)
	if svm := nftSaddrVmapRe.FindStringSubmatch(stmt); len(svm) == 2 {
		for _, entry := range splitTopLevelCommas(svm[1]) {
			idx := strings.LastIndexByte(entry, ':')
			if idx <= 0 {
				continue
			}
			sip := normalizeSourceIP(entry[:idx])
			if sip == "" {
				continue
			}
			act, jumpTarget := parseNftVerdictOrJump(entry[idx+1:])
			if jumpTarget != "" {
				traverseSubchain(tbl, jumpTarget, mergeInherited(inherited, "", nil, []string{sip}), visited, emit)
			} else if act != "" {
				emitForPortsOrIP(act, inherited.proto, inherited.ports, []string{sip}, remark, emit)
			}
		}
		return
	}

	// 7. Extract non-vmap `ip saddr` / `ip6 saddr` constraints
	srcIPs, hasSaddr := extractNftSourceIPs(tbl, stmt)
	if hasSaddr && len(srcIPs) == 0 {
		// Rule restricts saddr to an unexpanded/loopback/non-CIDR set; never widen to 0.0.0.0/0.
		return
	}
	effectiveSrcIPs := inherited.srcIPs
	if hasSaddr {
		effectiveSrcIPs = srcIPs
	}

	// 8. Check concatenated `meta l4proto . th dport vmap { tcp . 22 : accept, udp . 53 : accept }`
	if cvm := nftConcatVmapRe.FindStringSubmatch(stmt); len(cvm) == 2 {
		for _, entry := range splitTopLevelCommas(cvm[1]) {
			idx := strings.LastIndexByte(entry, ':')
			if idx <= 0 {
				continue
			}
			lhs, rhs := strings.TrimSpace(entry[:idx]), strings.TrimSpace(entry[idx+1:])
			pProto, pRange := parseConcatProtoPort(lhs)
			if pProto == "" || pRange == "" {
				continue
			}
			act, jumpTarget := parseNftVerdictOrJump(rhs)
			if jumpTarget != "" {
				traverseSubchain(tbl, jumpTarget, mergeInherited(inherited, pProto, []string{pRange}, effectiveSrcIPs), visited, emit)
			} else if act != "" {
				emitForPortsOrIP(act, pProto, []string{pRange}, effectiveSrcIPs, remark, emit)
			}
		}
		return
	}

	// 9. Check port Verdict Map (`tcp dport vmap { 22 : accept, 80 : jump web_in, 23 : drop }`)
	if dvm := nftDportVmapRe.FindStringSubmatch(stmt); len(dvm) == 4 {
		kw := dvm[1]
		if kw == "" {
			kw = "th"
		}
		pProto := resolveNftStmtProto(stmt, kw, inherited.proto)
		if pProto == "" {
			return
		}
		for _, entry := range splitTopLevelCommas(dvm[3]) {
			idx := strings.LastIndexByte(entry, ':')
			if idx <= 0 {
				continue
			}
			pr := resolvePortOrServiceToken(entry[:idx], pProto)
			if pr == "" {
				continue
			}
			act, jumpTarget := parseNftVerdictOrJump(entry[idx+1:])
			if jumpTarget != "" {
				traverseSubchain(tbl, jumpTarget, mergeInherited(inherited, pProto, []string{pr}, effectiveSrcIPs), visited, emit)
			} else if act != "" {
				emitForPortsOrIP(act, pProto, []string{pr}, effectiveSrcIPs, remark, emit)
			}
		}
		return
	}

	// 10. Determine terminal verdict (`accept`/`drop`/`reject`) or `jump`/`goto` target
	action, jumpTarget := parseNftVerdictOrJump(stmt)
	if action == "" && jumpTarget == "" {
		return
	}

	// 11. Check concatenated `meta l4proto . th dport { tcp . 22, udp . 53 }` or `@named_concat_set`
	if pairs, matchedConcat := extractNftConcatProtoPorts(tbl, stmt); matchedConcat {
		for _, pp := range pairs {
			if jumpTarget != "" {
				traverseSubchain(tbl, jumpTarget, mergeInherited(inherited, pp.proto, []string{pp.portRange}, effectiveSrcIPs), visited, emit)
			} else if action != "" {
				emitForPortsOrIP(action, pp.proto, []string{pp.portRange}, effectiveSrcIPs, remark, emit)
			}
		}
		return
	}

	// 12. Extract standard `tcp/udp/th dport` (`{ ... }`, `@named_set`, or single port/range/service)
	stmtProto, stmtPorts, hasDport := extractNftDports(tbl, stmt, inherited.proto)
	if hasDport && len(stmtPorts) == 0 {
		return
	}

	effectiveProto := inherited.proto
	if stmtProto != "" {
		effectiveProto = stmtProto
	} else if explicitP := detectExplicitL4Proto(stmt); explicitP != "" {
		if explicitP == "other" {
			return // ICMP / IGMP / ESP / non-TCP-UDP protocol rule
		}
		effectiveProto = explicitP
	}

	effectivePorts := inherited.ports
	if hasDport {
		effectivePorts = stmtPorts
	}

	if jumpTarget != "" {
		nextCtx := nftInheritedCtx{
			proto:  effectiveProto,
			ports:  effectivePorts,
			srcIPs: effectiveSrcIPs,
		}
		traverseSubchain(tbl, jumpTarget, nextCtx, visited, emit)
		return
	}

	if len(effectivePorts) > 0 {
		if effectiveProto == "" {
			effectiveProto = "tcp+udp"
		}
		emitForPortsOrIP(action, effectiveProto, effectivePorts, effectiveSrcIPs, remark, emit)
		return
	}

	// 13. Pure IP allow/drop rule (must have explicit source IP, and must NOT be an ICMP-only or sport-only rule)
	if len(effectiveSrcIPs) > 0 && !nftSportRe.MatchString(stmt) && !nftIcmpRe.MatchString(strings.ToLower(stmt)) {
		emitForPortsOrIP(action, "", nil, effectiveSrcIPs, remark, emit)
	}
}

func traverseSubchain(
	tbl *nftTableDef,
	target string,
	ctx nftInheritedCtx,
	visited map[string]bool,
	emit func(spec system.FirewallRuleSpec, remark string),
) {
	sub, ok := tbl.chains[target]
	if !ok || visited[target] {
		return
	}
	visited[target] = true
	evalNftChain(tbl, sub, ctx, visited, emit)
	delete(visited, target)
}

func mergeInherited(base nftInheritedCtx, proto string, ports []string, srcIPs []string) nftInheritedCtx {
	next := base
	if proto != "" {
		next.proto = proto
	}
	if len(ports) > 0 {
		next.ports = ports
	}
	if len(srcIPs) > 0 {
		next.srcIPs = srcIPs
	}
	return next
}

func emitForPortsOrIP(
	action string,
	proto string,
	ports []string,
	srcIPs []string,
	remark string,
	emit func(spec system.FirewallRuleSpec, remark string),
) {
	sources := srcIPs
	if len(sources) == 0 {
		sources = []string{""}
	}
	if len(ports) > 0 {
		if proto == "" {
			proto = "tcp"
		}
		for _, sip := range sources {
			for _, pr := range ports {
				emit(system.FirewallRuleSpec{
					RuleType:  "port",
					Action:    action,
					Proto:     proto,
					PortRange: pr,
					SourceIP:  sip,
				}, remark)
			}
		}
		return
	}
	for _, sip := range sources {
		if sip == "" {
			continue
		}
		emit(system.FirewallRuleSpec{
			RuleType: "ip",
			Action:   action,
			Proto:    "tcp",
			SourceIP: sip,
		}, remark)
	}
}

func parseNftVerdictOrJump(expr string) (action string, jumpTarget string) {
	if jm := nftJumpRe.FindStringSubmatch(expr); len(jm) == 2 {
		return "", jm[1]
	}
	matches := nftVerdictRe.FindAllStringSubmatch(strings.ToLower(expr), -1)
	if len(matches) == 0 {
		return "", ""
	}
	// Take the last verdict token in the statement (after any meter/ct/limit expressions)
	last := matches[len(matches)-1][1]
	switch last {
	case "accept":
		return "allow", ""
	case "drop", "reject":
		return "drop", ""
	default:
		return "", ""
	}
}

func extractNftSourceIPs(tbl *nftTableDef, stmt string) ([]string, bool) {
	if sm := nftSaddrSetRe.FindStringSubmatch(stmt); len(sm) == 2 {
		var out []string
		for _, elem := range splitCommaElementsClean(sm[1]) {
			if ip := normalizeSourceIP(elem); ip != "" {
				out = append(out, ip)
			}
		}
		return out, true
	}
	if nm := nftSaddrNamedRe.FindStringSubmatch(stmt); len(nm) == 2 {
		elems, ok := tbl.sets[nm[1]]
		if !ok || len(elems) == 0 || len(elems) > maxExpandedNamedSetElements {
			return nil, true
		}
		var out []string
		for _, elem := range elems {
			if ip := normalizeSourceIP(elem); ip != "" {
				out = append(out, ip)
			}
		}
		return out, true
	}
	if om := nftSaddrSingleRe.FindStringSubmatch(stmt); len(om) == 2 {
		tok := strings.TrimSpace(om[1])
		if tok == "vmap" || tok == "map" {
			return nil, false
		}
		if ip := normalizeSourceIP(tok); ip != "" {
			return []string{ip}, true
		}
		return nil, true
	}
	return nil, false
}

type protoPortPair struct {
	proto     string
	portRange string
}

func parseConcatProtoPort(expr string) (string, string) {
	parts := strings.Split(expr, ".")
	if len(parts) != 2 {
		return "", ""
	}
	pRaw := strings.ToLower(strings.TrimSpace(parts[0]))
	var proto string
	switch pRaw {
	case "tcp", "6":
		proto = "tcp"
	case "udp", "17":
		proto = "udp"
	default:
		return "", ""
	}
	pr := resolvePortOrServiceToken(parts[1], proto)
	if pr == "" {
		return "", ""
	}
	return proto, pr
}

func extractNftConcatProtoPorts(tbl *nftTableDef, stmt string) ([]protoPortPair, bool) {
	var rawElems []string
	if sm := nftConcatSetRe.FindStringSubmatch(stmt); len(sm) == 2 {
		rawElems = splitCommaElementsClean(sm[1])
	} else if nm := nftConcatNamedRe.FindStringSubmatch(stmt); len(nm) == 2 {
		elems, ok := tbl.sets[nm[1]]
		if !ok || len(elems) > maxExpandedNamedSetElements {
			return nil, true
		}
		rawElems = elems
	} else {
		return nil, false
	}
	var out []protoPortPair
	for _, elem := range rawElems {
		p, pr := parseConcatProtoPort(elem)
		if p != "" && pr != "" {
			out = append(out, protoPortPair{proto: p, portRange: pr})
		}
	}
	return out, true
}

func extractNftDports(tbl *nftTableDef, stmt string, inheritedProto string) (string, []string, bool) {
	if sm := nftDportSetRe.FindStringSubmatch(stmt); len(sm) == 4 {
		kw := sm[1]
		if kw == "" {
			kw = "th"
		}
		proto := resolveNftStmtProto(stmt, kw, inheritedProto)
		if proto == "" {
			return "", nil, true
		}
		var ports []string
		for _, elem := range splitCommaElementsClean(sm[3]) {
			if pr := resolvePortOrServiceToken(elem, proto); pr != "" {
				ports = append(ports, pr)
			}
		}
		return proto, ports, true
	}

	if nm := nftDportNamedRe.FindStringSubmatch(stmt); len(nm) == 4 {
		kw := nm[1]
		if kw == "" {
			kw = "th"
		}
		proto := resolveNftStmtProto(stmt, kw, inheritedProto)
		if proto == "" {
			return "", nil, true
		}
		elems, ok := tbl.sets[nm[3]]
		if !ok || len(elems) == 0 || len(elems) > maxExpandedNamedSetElements {
			return proto, nil, true
		}
		var ports []string
		for _, elem := range elems {
			if pr := resolvePortOrServiceToken(elem, proto); pr != "" {
				ports = append(ports, pr)
			}
		}
		return proto, ports, true
	}

	if dm := nftDportSingleRe.FindStringSubmatch(stmt); len(dm) == 4 {
		tok := strings.TrimSpace(dm[3])
		if tok == "vmap" || tok == "map" {
			return "", nil, false
		}
		kw := dm[1]
		if kw == "" {
			kw = "th"
		}
		proto := resolveNftStmtProto(stmt, kw, inheritedProto)
		if proto == "" {
			return "", nil, true
		}
		if pr := resolvePortOrServiceToken(tok, proto); pr != "" {
			return proto, []string{pr}, true
		}
		return proto, nil, true
	}

	return "", nil, false
}

func resolveNftStmtProto(stmt string, dportKeyword string, inheritedProto string) string {
	switch strings.ToLower(dportKeyword) {
	case "tcp":
		return "tcp"
	case "udp":
		return "udp"
	default: // "th" or "@th,16,16"
		if exp := detectExplicitL4Proto(stmt); exp != "" {
			if exp == "other" {
				return ""
			}
			return exp
		}
		if inheritedProto != "" {
			return inheritedProto
		}
		return "tcp+udp"
	}
}

// detectExplicitL4Proto returns "tcp", "udp", "tcp+udp", "other" (e.g. icmp), or "" (unspecified).
func detectExplicitL4Proto(stmt string) string {
	lower := strings.ToLower(stmt)
	if sm := nftL4ProtoSetRe.FindStringSubmatch(lower); len(sm) == 2 {
		var hasTCP, hasUDP bool
		for _, tok := range splitCommaElementsClean(sm[1]) {
			switch strings.TrimSpace(tok) {
			case "tcp", "6":
				hasTCP = true
			case "udp", "17":
				hasUDP = true
			}
		}
		switch {
		case hasTCP && hasUDP:
			return "tcp+udp"
		case hasTCP:
			return "tcp"
		case hasUDP:
			return "udp"
		default:
			return "other"
		}
	}
	if om := nftL4ProtoOneRe.FindStringSubmatch(lower); len(om) == 2 {
		switch strings.TrimSpace(om[1]) {
		case "tcp", "6":
			return "tcp"
		case "udp", "17":
			return "udp"
		default:
			return "other"
		}
	}
	return ""
}

// ParseIptablesInput parses `iptables -S` (or `iptables -S INPUT`) rules into normalized DiscoveredRule entries,
// supporting `--state NEW` / `--ctstate NEW` rules, symbolic port names, and user sub-chains jumped from `INPUT`.
func ParseIptablesInput(raw string) []DiscoveredRule {
	chains := make(map[string][]string)
	for _, rawLine := range strings.Split(raw, "\n") {
		line := strings.TrimSpace(rawLine)
		if !strings.HasPrefix(line, "-A ") {
			continue
		}
		rest := strings.TrimSpace(line[3:])
		spIdx := strings.IndexByte(rest, ' ')
		if spIdx <= 0 {
			continue
		}
		chainName := rest[:spIdx]
		chains[chainName] = append(chains[chainName], strings.TrimSpace(rest[spIdx+1:]))
	}
	if len(chains["INPUT"]) == 0 {
		return nil
	}

	var out []DiscoveredRule
	seen := make(map[string]struct{})
	addUnique := func(spec system.FirewallRuleSpec, remark string) {
		key := fmt.Sprintf("%s|%s|%s|%s|%s", spec.RuleType, spec.Action, spec.Proto, spec.PortRange, spec.SourceIP)
		if _, ok := seen[key]; ok {
			return
		}
		seen[key] = struct{}{}
		out = append(out, DiscoveredRule{Spec: spec, Remark: remark})
	}

	visited := map[string]bool{"INPUT": true}
	var evalChain func(chainName string)
	evalChain = func(chainName string) {
		if isOverlayInternalChain(chainName) || strings.HasPrefix(strings.ToUpper(chainName), "UFW-") || strings.HasPrefix(strings.ToUpper(chainName), "DOCKER") {
			return
		}
		for _, ruleArgs := range chains[chainName] {
			tokens := splitShellTokens(ruleArgs)
			var proto, srcIP, dport, multiDports, jump, comment, stateVal, inIface string
			var hasNegatedMatch, hasSrcFlag, hasSportOnly bool
			negated := false

			for i := 0; i < len(tokens); i++ {
				tok := tokens[i]
				if tok == "!" {
					negated = true
					continue
				}
				switch tok {
				case "-i", "--in-interface":
					if i+1 < len(tokens) {
						if negated {
							hasNegatedMatch = true
						} else {
							inIface = tokens[i+1]
						}
						i++
					}
				case "-o", "--out-interface":
					if i+1 < len(tokens) {
						inIface = "OUTBOUND_SKIP"
						i++
					}
				case "-p", "--protocol":
					if i+1 < len(tokens) {
						if negated {
							hasNegatedMatch = true
						} else {
							proto = strings.ToLower(tokens[i+1])
						}
						i++
					}
				case "-s", "--source", "--src":
					if i+1 < len(tokens) {
						hasSrcFlag = true
						if negated {
							hasNegatedMatch = true
						} else {
							srcIP = normalizeSourceIP(tokens[i+1])
						}
						i++
					}
				case "--dport", "--destination-port":
					if i+1 < len(tokens) {
						if negated {
							hasNegatedMatch = true
						} else {
							dport = tokens[i+1]
						}
						i++
					}
				case "--dports", "--destination-ports":
					if i+1 < len(tokens) {
						if negated {
							hasNegatedMatch = true
						} else {
							multiDports = tokens[i+1]
						}
						i++
					}
				case "--sport", "--sports", "--source-port", "--source-ports":
					if i+1 < len(tokens) {
						hasSportOnly = true
						i++
					}
				case "--ctstate", "--state":
					if i+1 < len(tokens) {
						if negated {
							hasNegatedMatch = true
						} else {
							stateVal = strings.ToUpper(tokens[i+1])
						}
						i++
					}
				case "-j", "--jump", "-g", "--goto":
					if i+1 < len(tokens) {
						jump = tokens[i+1]
						i++
					}
				case "--comment":
					if i+1 < len(tokens) {
						comment = strings.Trim(tokens[i+1], `"'`)
						i++
					}
				}
				negated = false
			}

			if hasNegatedMatch || inIface == "lo" || inIface == "OUTBOUND_SKIP" {
				continue
			}
			// Skip baseline RELATED,ESTABLISHED / INVALID conntrack rules while keeping `--state NEW` rules!
			if stateVal != "" && !strings.Contains(stateVal, "NEW") && !strings.Contains(stateVal, "UNTRACKED") {
				continue
			}
			if hasSrcFlag && srcIP == "" {
				continue // loopback 127.0.0.0/8 or unparseable source; never widen to 0.0.0.0/0
			}

			switch proto {
			case "6":
				proto = "tcp"
			case "17":
				proto = "udp"
			}

			upperJump := strings.ToUpper(jump)
			action := ""
			switch upperJump {
			case "ACCEPT":
				action = "allow"
			case "DROP", "REJECT":
				action = "drop"
			default:
				// Follow unconditional jump to a user-defined sub-chain in the same table
				if jump != "" && dport == "" && multiDports == "" && !hasSrcFlag {
					if _, exists := chains[jump]; exists && !visited[jump] {
						visited[jump] = true
						evalChain(jump)
						delete(visited, jump)
					}
				}
				continue
			}

			rem := comment
			if rem == "" {
				rem = "系统已有规则 (iptables)"
			}

			if multiDports != "" && (proto == "tcp" || proto == "udp") {
				for _, part := range strings.Split(multiDports, ",") {
					pr := resolvePortOrServiceToken(part, proto)
					if pr != "" {
						addUnique(system.FirewallRuleSpec{
							RuleType:  "port",
							Action:    action,
							Proto:     proto,
							PortRange: pr,
							SourceIP:  srcIP,
						}, rem)
					}
				}
				continue
			}
			if dport != "" && (proto == "tcp" || proto == "udp") {
				pr := resolvePortOrServiceToken(dport, proto)
				if pr != "" {
					addUnique(system.FirewallRuleSpec{
						RuleType:  "port",
						Action:    action,
						Proto:     proto,
						PortRange: pr,
						SourceIP:  srcIP,
					}, rem)
				}
				continue
			}
			if srcIP != "" && dport == "" && multiDports == "" && !hasSportOnly && (proto == "" || proto == "all") {
				addUnique(system.FirewallRuleSpec{
					RuleType: "ip",
					Action:   action,
					Proto:    "tcp",
					SourceIP: srcIP,
				}, rem)
			}
		}
	}

	evalChain("INPUT")
	return out
}

func loadUFWAppProfiles(dir string) map[string][]struct{ portRange, proto string } {
	out := make(map[string][]struct{ portRange, proto string })
	entries, err := os.ReadDir(dir)
	if err != nil {
		return out
	}
	for _, ent := range entries {
		if ent.IsDir() || strings.HasPrefix(ent.Name(), ".") {
			continue
		}
		f, err := os.Open(filepath.Join(dir, ent.Name()))
		if err != nil {
			continue
		}
		var curSection string
		sc := bufio.NewScanner(f)
		for sc.Scan() {
			line := strings.TrimSpace(sc.Text())
			if line == "" || strings.HasPrefix(line, "#") || strings.HasPrefix(line, ";") {
				continue
			}
			if strings.HasPrefix(line, "[") && strings.HasSuffix(line, "]") {
				curSection = strings.ToLower(strings.TrimSpace(line[1 : len(line)-1]))
				continue
			}
			if curSection != "" && strings.HasPrefix(strings.ToLower(line), "ports=") {
				rawPorts := strings.TrimSpace(line[len("ports="):])
				for _, group := range strings.Split(rawPorts, "|") {
					group = strings.TrimSpace(group)
					if pm := ufwPortProtoRe.FindStringSubmatch(group); len(pm) == 3 {
						proto := pm[2]
						if proto == "" {
							proto = "tcp+udp"
						}
						for _, tok := range strings.Split(pm[1], ",") {
							if pr := normalizePortRangeToken(tok); pr != "" {
								out[curSection] = append(out[curSection], struct{ portRange, proto string }{pr, proto})
							}
						}
					}
				}
			}
		}
		_ = f.Close()
	}
	return out
}

func getEtcServicesMap() map[string]string {
	etcServicesOnce.Do(func() {
		m := make(map[string]string, 256)
		if f, err := os.Open("/etc/services"); err == nil {
			defer f.Close()
			sc := bufio.NewScanner(f)
			for sc.Scan() {
				line := sc.Text()
				if hash := strings.IndexByte(line, '#'); hash >= 0 {
					line = line[:hash]
				}
				fields := strings.Fields(line)
				if len(fields) < 2 {
					continue
				}
				pp := strings.SplitN(fields[1], "/", 2)
				if len(pp) != 2 {
					continue
				}
				portNum, err := strconv.Atoi(pp[0])
				if err != nil || portNum < 1 || portNum > 65535 {
					continue
				}
				proto := strings.ToLower(strings.TrimSpace(pp[1]))
				if proto != "tcp" && proto != "udp" {
					continue
				}
				portStr := strconv.Itoa(portNum)
				names := append([]string{fields[0]}, fields[2:]...)
				for _, name := range names {
					lower := strings.ToLower(strings.TrimSpace(name))
					if lower == "" {
						continue
					}
					if _, exists := m[lower+"/"+proto]; !exists {
						m[lower+"/"+proto] = portStr
					}
					if _, exists := m[lower]; !exists {
						m[lower] = portStr
					}
				}
			}
		}
		etcServicesMap = m
	})
	return etcServicesMap
}

func lookupServicePort(serviceName string, proto string) string {
	lower := strings.ToLower(strings.TrimSpace(serviceName))
	if lower == "" {
		return ""
	}
	if wk, ok := wellKnownServices[lower]; ok && len(wk) == 1 {
		return wk[0].portRange
	}
	m := getEtcServicesMap()
	p := strings.ToLower(strings.TrimSpace(proto))
	if (p == "tcp" || p == "udp") && m[lower+"/"+p] != "" {
		return m[lower+"/"+p]
	}
	return m[lower]
}

// resolvePortOrServiceToken resolves numeric ports ("80"), ranges ("8000-8010", "8000:8010"),
// and symbolic `/etc/services` names ("ssh", "http", "https", "http-alt", "ssh-http", etc.).
func resolvePortOrServiceToken(raw string, proto string) string {
	if pr := normalizePortRangeToken(raw); pr != "" {
		return pr
	}
	s := strings.TrimSpace(raw)
	if s == "" {
		return ""
	}
	if p := lookupServicePort(s, proto); p != "" {
		return p
	}
	return ""
}

func normalizePortRangeToken(raw string) string {
	s := strings.TrimSpace(strings.ReplaceAll(raw, ":", "-"))
	if s == "" {
		return ""
	}
	parts := strings.Split(s, "-")
	if len(parts) == 1 {
		p, err := strconv.Atoi(strings.TrimSpace(parts[0]))
		if err != nil || p < 1 || p > 65535 {
			return ""
		}
		return strconv.Itoa(p)
	}
	if len(parts) == 2 {
		p1, err1 := strconv.Atoi(strings.TrimSpace(parts[0]))
		p2, err2 := strconv.Atoi(strings.TrimSpace(parts[1]))
		if err1 != nil || err2 != nil || p1 < 1 || p2 < p1 || p2 > 65535 {
			return ""
		}
		if p1 == p2 {
			return strconv.Itoa(p1)
		}
		return fmt.Sprintf("%d-%d", p1, p2)
	}
	return ""
}

func normalizeSourceIP(raw string) string {
	s := strings.TrimSpace(raw)
	if s == "" {
		return ""
	}
	if strings.Contains(s, "/") {
		ip, ipNet, err := net.ParseCIDR(s)
		if err != nil || ipNet == nil {
			return ""
		}
		if ip != nil && ip.IsLoopback() {
			return ""
		}
		ones, bits := ipNet.Mask.Size()
		if ones == 0 {
			return "" // 0.0.0.0/0 or ::/0 means "any", not a specific IP restriction
		}
		if ones == bits && ip != nil {
			if ip4 := ip.To4(); ip4 != nil {
				return ip4.String()
			}
			return ip.String()
		}
		return ipNet.String()
	}
	ip := net.ParseIP(s)
	if ip == nil || ip.IsLoopback() || ip.IsUnspecified() {
		return ""
	}
	if ip4 := ip.To4(); ip4 != nil {
		return ip4.String()
	}
	return ip.String()
}

type nftRuleHandleRef struct {
	Family string
	Table  string
	Chain  string
	Handle string
}

// FindStandaloneNftRuleHandles locates standalone (single-target, non-set) inbound nftables rule handles
// in `nft -a list ruleset` output matching `sub`, so pre-existing standalone CLI rules can be cleanly deleted.
func FindStandaloneNftRuleHandles(rawWithHandles string, sub system.FirewallRuleSpec) []nftRuleHandleRef {
	// Parse AST first to know which chains in each table are reachable from inbound hooks (`input` / `ingress`).
	astTables := parseNftTablesAST(rawWithHandles)
	inboundChains := make(map[string]bool)
	for _, tbl := range astTables {
		reachable := make(map[string]bool)
		var markReachable func(cname string)
		markReachable = func(cname string) {
			if reachable[cname] {
				return
			}
			ch, ok := tbl.chains[cname]
			if !ok || isOverlayInternalChain(cname) {
				return
			}
			reachable[cname] = true
			for _, st := range ch.statements {
				clean := nftQuotedRe.ReplaceAllString(st, `""`)
				for _, jm := range nftJumpRe.FindAllStringSubmatch(clean, -1) {
					if len(jm) == 2 {
						markReachable(jm[1])
					}
				}
			}
		}
		for _, cname := range tbl.order {
			if tbl.chains[cname].isInboundRoot {
				markReachable(cname)
			}
		}
		for cname := range reachable {
			inboundChains[tbl.family+"|"+tbl.name+"|"+cname] = true
		}
	}

	var refs []nftRuleHandleRef
	var curFamily, curTable, curChain string
	depth := 0
	tableDepth := 0
	chainDepth := 0

	for _, rawLine := range strings.Split(rawWithHandles, "\n") {
		trimmed := strings.TrimSpace(rawLine)
		if trimmed == "" || strings.HasPrefix(trimmed, "#") {
			continue
		}
		// Extract trailing `# handle <N>` before stripping comments
		handle := ""
		if hm := nftHandleRe.FindStringSubmatch(trimmed); len(hm) == 2 {
			handle = hm[1]
		}
		noComment := strings.TrimSpace(stripNftLineComments(trimmed))
		if noComment == "" {
			continue
		}

		openCount := countUnquotedChar(noComment, '{')
		closeCount := countUnquotedChar(noComment, '}')

		fields := strings.Fields(noComment)
		if depth == 0 && len(fields) >= 2 && fields[0] == "table" && openCount > 0 {
			if len(fields) >= 3 && fields[2] != "{" {
				curFamily, curTable = fields[1], fields[2]
			} else {
				curFamily, curTable = "ip", strings.TrimSuffix(fields[1], "{")
			}
			tableDepth = 1
		} else if depth == tableDepth && len(fields) >= 2 && fields[0] == "chain" && openCount > 0 {
			curChain = strings.TrimSuffix(fields[1], "{")
			chainDepth = depth + 1
		} else if chainDepth > 0 && depth == chainDepth && handle != "" && openCount == 0 && closeCount == 0 {
			// Single-line, non-set rule inside curChain
			if inboundChains[curFamily+"|"+curTable+"|"+curChain] && !strings.Contains(noComment, "@") {
				dummyTbl := &nftTableDef{family: curFamily, name: curTable, sets: map[string][]string{}, chains: map[string]*nftChainDef{}}
				dummyCh := &nftChainDef{name: curChain}
				var matched []system.FirewallRuleSpec
				evalNftStatement(dummyTbl, dummyCh, noComment, "", nftInheritedCtx{}, map[string]bool{}, func(sp system.FirewallRuleSpec, _ string) {
					matched = append(matched, sp)
				})
				if len(matched) == 1 {
					got := matched[0]
					wantProto := defaultProto(sub.Proto)
					if sub.RuleType != "port" {
						wantProto = "tcp"
					}
					if got.RuleType == sub.RuleType &&
						got.Action == sub.Action &&
						got.Proto == wantProto &&
						got.PortRange == sub.PortRange &&
						got.SourceIP == sub.SourceIP {
						refs = append(refs, nftRuleHandleRef{
							Family: curFamily,
							Table:  curTable,
							Chain:  curChain,
							Handle: handle,
						})
					}
				}
			}
		}

		depth += openCount - closeCount
		if depth < chainDepth {
			curChain = ""
			chainDepth = 0
		}
		if depth < tableDepth {
			curFamily, curTable = "", ""
			tableDepth = 0
		}
		if depth < 0 {
			depth = 0
		}
	}
	return refs
}

func countUnquotedChar(s string, target byte) int {
	inQuote := false
	n := 0
	for i := 0; i < len(s); i++ {
		c := s[i]
		if c == '"' && (i == 0 || s[i-1] != '\\') {
			inQuote = !inQuote
			continue
		}
		if !inQuote && c == target {
			n++
		}
	}
	return n
}

func splitShellTokens(line string) []string {
	var out []string
	var cur strings.Builder
	var quote rune
	for _, r := range line {
		switch {
		case quote != 0:
			if r == quote {
				quote = 0
			} else {
				cur.WriteRune(r)
			}
		case r == '"' || r == '\'':
			quote = r
		case r == ' ' || r == '\t':
			if cur.Len() > 0 {
				out = append(out, cur.String())
				cur.Reset()
			}
		default:
			cur.WriteRune(r)
		}
	}
	if cur.Len() > 0 {
		out = append(out, cur.String())
	}
	return out
}
