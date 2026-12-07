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
	"time"

	"github.com/NotPeppa/ZeroPanel/internal/system"
	sysExec "github.com/NotPeppa/ZeroPanel/internal/system/exec"
)

// DiscoveredRule represents an active inbound rule parsed from the host's live firewall backend.
type DiscoveredRule struct {
	Spec   system.FirewallRuleSpec
	Remark string
}

var (
	ufwStatusLineRe   = regexp.MustCompile(`^(.+?)\s{2,}(ALLOW IN|ALLOW|DENY IN|DENY|REJECT IN|REJECT|LIMIT IN|LIMIT)\s{2,}(.+)$`)
	ufwPortProtoRe    = regexp.MustCompile(`^([0-9,:]+)(?:/(tcp|udp))?$`)
	fwRichFamilyRe    = regexp.MustCompile(`source\s+address="([^"]+)"`)
	fwRichPortRe      = regexp.MustCompile(`port\s+port="([^"]+)"\s+protocol="(tcp|udp)"`)
	nftZpCommentRe    = regexp.MustCompile(`comment\s+"zp:(port|ip):(allow|drop):(tcp|udp|ip):([^:"]+):([^"]+)"`)
	nftDportSingleRe  = regexp.MustCompile(`\b(tcp|udp)\s+dport\s+(\d+(?:-\d+)?)\b`)
	nftDportSetRe     = regexp.MustCompile(`\b(tcp|udp)\s+dport\s+\{\s*([^}]+)\s*\}`)
	nftSaddrRe        = regexp.MustCompile(`\bip6?\s+saddr\s+([^\s]+)\b`)
	wellKnownServices = map[string][]struct {
		portRange string
		proto     string
	}{
		"ssh":         {{portRange: "22", proto: "tcp"}},
		"openssh":     {{portRange: "22", proto: "tcp"}},
		"http":        {{portRange: "80", proto: "tcp"}},
		"www":         {{portRange: "80", proto: "tcp"}},
		"nginx http":  {{portRange: "80", proto: "tcp"}},
		"https":       {{portRange: "443", proto: "tcp"}},
		"www secure":  {{portRange: "443", proto: "tcp"}},
		"nginx https": {{portRange: "443", proto: "tcp"}},
		"nginx full":  {{portRange: "80", proto: "tcp"}, {portRange: "443", proto: "tcp"}},
		"www full":    {{portRange: "80", proto: "tcp"}, {portRange: "443", proto: "tcp"}},
		"apache":      {{portRange: "80", proto: "tcp"}},
		"apache full": {{portRange: "80", proto: "tcp"}, {portRange: "443", proto: "tcp"}},
		"dns":         {{portRange: "53", proto: "tcp+udp"}},
		"ftp":         {{portRange: "21", proto: "tcp"}},
		"smtp":        {{portRange: "25", proto: "tcp"}},
		"smtps":       {{portRange: "465", proto: "tcp"}},
		"submission":  {{portRange: "587", proto: "tcp"}},
		"imap":        {{portRange: "143", proto: "tcp"}},
		"imaps":       {{portRange: "993", proto: "tcp"}},
		"pop3":        {{portRange: "110", proto: "tcp"}},
		"pop3s":       {{portRange: "995", proto: "tcp"}},
		"mysql":       {{portRange: "3306", proto: "tcp"}},
		"postgresql":  {{portRange: "5432", proto: "tcp"}},
		"redis":       {{portRange: "6379", proto: "tcp"}},
		"cockpit":     {{portRange: "9090", proto: "tcp"}},
	}
)

// DiscoverLiveRules inspects the currently active OS firewall backend and returns normalized inbound rules.
func DiscoverLiveRules(ctx context.Context, backendName string, runner *sysExec.Runner) ([]DiscoveredRule, error) {
	if runner == nil {
		runner = sysExec.NewRunner(nil)
	}
	switch strings.ToLower(strings.TrimSpace(backendName)) {
	case "ufw":
		bin, ok := lookBin("ufw")
		if !ok {
			return nil, nil
		}
		res, err := runner.Run(ctx, 8*time.Second, bin, "status")
		if err != nil {
			return nil, err
		}
		appProfiles := loadUFWAppProfiles("/etc/ufw/applications.d")
		return ParseUFWStatus(res.Stdout, appProfiles), nil

	case "firewalld":
		bin, ok := lookBin("firewall-cmd")
		if !ok {
			return nil, nil
		}
		portsOut, _ := runner.Run(ctx, 8*time.Second, bin, "--list-ports")
		svcsOut, _ := runner.Run(ctx, 8*time.Second, bin, "--list-services")
		richOut, _ := runner.Run(ctx, 8*time.Second, bin, "--list-rich-rules")
		return ParseFirewalldOutput(portsOut.Stdout, svcsOut.Stdout, richOut.Stdout), nil

	case "nftables":
		bin, ok := lookBin("nft")
		if !ok {
			return nil, nil
		}
		res, err := runner.Run(ctx, 8*time.Second, bin, "list", "ruleset")
		if err != nil {
			return nil, err
		}
		return ParseNftablesRuleset(res.Stdout), nil

	case "iptables":
		bin, ok := lookBin("iptables")
		if !ok {
			return nil, nil
		}
		res, err := runner.Run(ctx, 8*time.Second, bin, "-S", "INPUT")
		if err != nil {
			return nil, err
		}
		return ParseIptablesInput(res.Stdout), nil

	default:
		return nil, nil
	}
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
				continue // unrecognized source token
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
		pr := normalizePortRangeToken(parts[0])
		proto, err := NormalizeProto(parts[1])
		if pr == "" || err != nil {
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
		srcIP := ""
		if sm := fwRichFamilyRe.FindStringSubmatch(line); len(sm) == 2 {
			srcIP = normalizeSourceIP(sm[1])
		}
		if pm := fwRichPortRe.FindStringSubmatch(line); len(pm) == 3 {
			pr := normalizePortRangeToken(pm[1])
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

// ParseNftablesRuleset extracts inbound filter rules from `nft list ruleset`.
func ParseNftablesRuleset(raw string) []DiscoveredRule {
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

	inChain := false
	isInputHook := false
	braceDepth := 0

	for _, rawLine := range strings.Split(raw, "\n") {
		line := strings.TrimSpace(rawLine)
		if strings.HasPrefix(line, "chain ") && strings.HasSuffix(line, "{") {
			inChain = true
			isInputHook = false
			braceDepth = 1
			continue
		}
		if !inChain {
			continue
		}
		braceDepth += strings.Count(line, "{") - strings.Count(line, "}")
		if braceDepth <= 0 {
			inChain = false
			isInputHook = false
			continue
		}
		if strings.Contains(line, "hook input") {
			isInputHook = true
			continue
		}
		if !isInputHook {
			continue
		}
		// Skip loopback / conntrack baseline plumbing
		if strings.Contains(line, "ct state") || strings.Contains(line, `iif "lo"`) || strings.Contains(line, `iifname "lo"`) {
			continue
		}

		// 1. Exact ZeroPanel-tagged rule
		if zm := nftZpCommentRe.FindStringSubmatch(line); len(zm) == 6 {
			rType, act, proto, pr, src := zm[1], zm[2], zm[3], zm[4], zm[5]
			if src == "any" {
				src = ""
			}
			if rType == "ip" {
				proto = "tcp"
				pr = ""
			}
			addUnique(system.FirewallRuleSpec{
				RuleType:  rType,
				Action:    act,
				Proto:     proto,
				PortRange: pr,
				SourceIP:  src,
			}, "系统已有规则 (nftables)")
			continue
		}

		action := ""
		switch {
		case strings.Contains(" "+line+" ", " accept ") || strings.HasSuffix(line, " accept"):
			action = "allow"
		case strings.Contains(" "+line+" ", " drop ") || strings.HasSuffix(line, " drop") ||
			strings.Contains(" "+line+" ", " reject ") || strings.HasSuffix(line, " reject"):
			action = "drop"
		default:
			continue
		}

		srcIP := ""
		if sm := nftSaddrRe.FindStringSubmatch(line); len(sm) == 2 {
			srcIP = normalizeSourceIP(sm[1])
		}

		if setM := nftDportSetRe.FindStringSubmatch(line); len(setM) == 3 {
			proto := setM[1]
			for _, tok := range strings.Split(setM[2], ",") {
				pr := normalizePortRangeToken(tok)
				if pr != "" {
					addUnique(system.FirewallRuleSpec{
						RuleType:  "port",
						Action:    action,
						Proto:     proto,
						PortRange: pr,
						SourceIP:  srcIP,
					}, "系统已有规则 (nftables)")
				}
			}
			continue
		}

		if dm := nftDportSingleRe.FindStringSubmatch(line); len(dm) == 3 {
			pr := normalizePortRangeToken(dm[2])
			if pr != "" {
				addUnique(system.FirewallRuleSpec{
					RuleType:  "port",
					Action:    action,
					Proto:     dm[1],
					PortRange: pr,
					SourceIP:  srcIP,
				}, "系统已有规则 (nftables)")
			}
			continue
		}

		if srcIP != "" {
			addUnique(system.FirewallRuleSpec{
				RuleType: "ip",
				Action:   action,
				Proto:    "tcp",
				SourceIP: srcIP,
			}, "系统已有规则 (nftables)")
		}
	}

	return out
}

// ParseIptablesInput parses `iptables -S INPUT` rules into normalized DiscoveredRule entries.
func ParseIptablesInput(raw string) []DiscoveredRule {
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

	for _, rawLine := range strings.Split(raw, "\n") {
		line := strings.TrimSpace(rawLine)
		if !strings.HasPrefix(line, "-A INPUT ") {
			continue
		}
		if strings.Contains(line, "-i lo") || strings.Contains(line, "--ctstate") || strings.Contains(line, "--state ") {
			continue
		}
		tokens := splitShellTokens(line)
		var proto, srcIP, dport, multiDports, jump, comment string
		negated := false
		for i := 0; i < len(tokens); i++ {
			tok := tokens[i]
			if tok == "!" {
				negated = true
				continue
			}
			switch tok {
			case "-p":
				if i+1 < len(tokens) && !negated {
					proto = strings.ToLower(tokens[i+1])
					i++
				}
			case "-s":
				if i+1 < len(tokens) && !negated {
					srcIP = normalizeSourceIP(tokens[i+1])
					i++
				}
			case "--dport":
				if i+1 < len(tokens) && !negated {
					dport = tokens[i+1]
					i++
				}
			case "--dports":
				if i+1 < len(tokens) && !negated {
					multiDports = tokens[i+1]
					i++
				}
			case "-j":
				if i+1 < len(tokens) {
					jump = strings.ToUpper(tokens[i+1])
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

		action := ""
		switch jump {
		case "ACCEPT":
			action = "allow"
		case "DROP", "REJECT":
			action = "drop"
		default:
			continue
		}

		rem := comment
		if rem == "" {
			rem = "系统已有规则 (iptables)"
		}

		if multiDports != "" && (proto == "tcp" || proto == "udp") {
			for _, part := range strings.Split(multiDports, ",") {
				pr := normalizePortRangeToken(part)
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
			pr := normalizePortRangeToken(dport)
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
		if srcIP != "" && dport == "" && multiDports == "" && (proto == "" || proto == "all") {
			addUnique(system.FirewallRuleSpec{
				RuleType: "ip",
				Action:   action,
				Proto:    "tcp",
				SourceIP: srcIP,
			}, rem)
		}
	}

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
				// UFW app profile syntax: `ports=80,443/tcp` or `ports=53` or `ports=137,138/udp|139,445/tcp`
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

func normalizePortRangeToken(raw string) string {
	s := strings.TrimSpace(strings.ReplaceAll(raw, ":", "-"))
	if s == "" {
		return ""
	}
	parts := strings.Split(s, "-")
	if len(parts) == 1 {
		p, err := strconv.Atoi(parts[0])
		if err != nil || p < 1 || p > 65535 {
			return ""
		}
		return strconv.Itoa(p)
	}
	if len(parts) == 2 {
		p1, err1 := strconv.Atoi(parts[0])
		p2, err2 := strconv.Atoi(parts[1])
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
		ones, bits := ipNet.Mask.Size()
		if ones == bits && ip != nil {
			if ip4 := ip.To4(); ip4 != nil {
				return ip4.String()
			}
			return ip.String()
		}
		return ipNet.String()
	}
	ip := net.ParseIP(s)
	if ip == nil {
		return ""
	}
	if ip4 := ip.To4(); ip4 != nil {
		return ip4.String()
	}
	return ip.String()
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
