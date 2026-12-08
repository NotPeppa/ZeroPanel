package fw

import (
	"bytes"
	"context"
	"fmt"
	"os"
	osexec "os/exec"
	"path/filepath"
	"regexp"
	"strconv"
	"strings"
	"time"

	"github.com/NotPeppa/ZeroPanel/internal/system"
	sysExec "github.com/NotPeppa/ZeroPanel/internal/system/exec"
)

var nftHandleRe = regexp.MustCompile(`#\s*handle\s+(\d+)\s*$`)

// NormalizeProto normalizes user input ("tcp", "udp", "tcp+udp", "tcp/udp", "both") into canonical form.
func NormalizeProto(proto string) (string, error) {
	switch strings.ToLower(strings.TrimSpace(proto)) {
	case "", "tcp":
		return "tcp", nil
	case "udp":
		return "udp", nil
	case "tcp+udp", "tcp/udp", "udp+tcp", "udp/tcp", "both":
		return "tcp+udp", nil
	default:
		return "", fmt.Errorf("proto 必须为 tcp、udp 或 tcp+udp")
	}
}

// ExpandProtos expands a canonical protocol into individual L4 protocols ("tcp", "udp", or both).
func ExpandProtos(proto string) []string {
	switch strings.ToLower(strings.TrimSpace(proto)) {
	case "tcp+udp", "tcp/udp", "udp+tcp", "udp/tcp", "both":
		return []string{"tcp", "udp"}
	case "udp":
		return []string{"udp"}
	default:
		return []string{"tcp"}
	}
}

// ProtoIncludesTCP reports whether proto covers TCP traffic (used for panel/SSH self-lockout checks).
func ProtoIncludesTCP(proto string) bool {
	for _, p := range ExpandProtos(proto) {
		if p == "tcp" {
			return true
		}
	}
	return false
}

func lookBin(name string) (string, bool) {
	if p, err := osexec.LookPath(name); err == nil && p != "" {
		return p, true
	}
	for _, dir := range []string{"/usr/sbin", "/sbin", "/usr/bin", "/bin"} {
		cand := filepath.Join(dir, name)
		if st, err := os.Stat(cand); err == nil && !st.IsDir() {
			return cand, true
		}
	}
	return "", false
}

// NewBackendByName constructs a specific firewall backend driver for the given runner.
func NewBackendByName(name string, runner *sysExec.Runner) system.Firewall {
	switch strings.ToLower(strings.TrimSpace(name)) {
	case "firewalld":
		return &firewalldBackend{runner: runner}
	case "ufw":
		return &ufwBackend{runner: runner}
	case "nftables":
		return &nftBackend{runner: runner}
	case "iptables":
		return &iptablesBackend{runner: runner}
	default:
		return &noopFirewall{}
	}
}

func Detect(runner *sysExec.Runner) system.Firewall {
	ctx := context.Background()
	if bin, ok := lookBin("firewall-cmd"); ok {
		if res, err := runner.Run(ctx, 5*time.Second, bin, "--state"); err == nil && strings.TrimSpace(res.Stdout) == "running" {
			return &firewalldBackend{runner: runner}
		}
	}
	if bin, ok := lookBin("ufw"); ok {
		if res, err := runner.Run(ctx, 5*time.Second, bin, "status"); err == nil && strings.Contains(res.Stdout, "Status: active") {
			return &ufwBackend{runner: runner}
		}
	}
	if bin, ok := lookBin("nft"); ok {
		if res, err := runner.Run(ctx, 5*time.Second, bin, "list", "tables"); err == nil && strings.TrimSpace(res.Stdout) != "" {
			return &nftBackend{runner: runner}
		}
	}
	if bin, ok := lookBin("iptables"); ok {
		if _, err := runner.Run(ctx, 5*time.Second, bin, "-S"); err == nil {
			return &iptablesBackend{runner: runner}
		}
	}
	return &noopFirewall{}
}

// ListCandidates returns all selectable firewall backends for the current host OS, marking installed/active/recommended states.
func ListCandidates(info system.OSInfo) []system.FirewallCandidate {
	runner := sysExec.NewRunner(nil)
	active := Detect(runner).Name()
	isLinux := info.OS == "linux"

	_, hasUFW := lookBin("ufw")
	_, hasFirewalld := lookBin("firewall-cmd")
	_, hasNft := lookBin("nft")
	_, hasIptables := lookBin("iptables")

	return []system.FirewallCandidate{
		{
			ID:          "ufw",
			Name:        "UFW (Uncomplicated Firewall)",
			Package:     "ufw",
			Description: "语法简洁直观，默认拒绝未放行入站连接，适合 Debian / Ubuntu 及常规单机服务器",
			Recommended: info.Family == "debian",
			Supported:   isLinux && (info.Family == "debian" || info.Family == "alpine" || hasUFW),
			Installed:   hasUFW,
			Active:      active == "ufw",
		},
		{
			ID:          "firewalld",
			Name:        "Firewalld 动态防火墙",
			Package:     "firewalld",
			Description: "支持动态区域 (Zone) 与富规则热重载，适合 RHEL / Rocky / AlmaLinux 与 Debian/Ubuntu",
			Recommended: info.Family == "rhel",
			Supported:   isLinux && (info.Family == "rhel" || info.Family == "debian" || hasFirewalld) && info.InitSystem == "systemd",
			Installed:   hasFirewalld,
			Active:      active == "firewalld",
		},
		{
			ID:          "nftables",
			Name:        "nftables 内核包过滤",
			Package:     "nftables",
			Description: "新一代 Linux 内核原生包过滤框架，创建独立 inet zeropanel 表，不干扰 Docker 网络",
			Recommended: info.Family == "alpine",
			Supported:   isLinux && (info.Family == "debian" || info.Family == "rhel" || info.Family == "alpine" || hasNft),
			Installed:   hasNft,
			Active:      active == "nftables",
		},
		{
			ID:          "iptables",
			Name:        "iptables 经典规则表",
			Package:     "iptables",
			Description: "传统 Netfilter INPUT 链规则管理，兼容性广，按需插入放行与封禁条目",
			Recommended: false,
			Supported:   isLinux && (info.Family == "debian" || info.Family == "rhel" || info.Family == "alpine" || hasIptables),
			Installed:   hasIptables,
			Active:      active == "iptables",
		},
	}
}

// ActivateBackend installs (if needed) and safely activates the user-chosen firewall backend,
// pre-allowing safeTCPPorts (SSH + Panel) and replaying savedRules BEFORE enforcement locks inbound traffic.
func ActivateBackend(
	ctx context.Context,
	plat system.Platform,
	target string,
	safeTCPPorts []int,
	savedRules []system.FirewallRuleSpec,
) (system.Firewall, string, error) {
	info := plat.Info()
	if info.OS != "linux" {
		return nil, "", fmt.Errorf("当前系统 (%s) 不支持安装 Linux 内核防火墙组件", info.OS)
	}

	target = strings.ToLower(strings.TrimSpace(target))
	var binName, pkgName string
	switch target {
	case "ufw":
		binName, pkgName = "ufw", "ufw"
		if info.Family != "debian" && info.Family != "alpine" {
			if _, ok := lookBin(binName); !ok {
				return nil, "", fmt.Errorf("当前发行版 (%s) 默认官方源不提供 ufw，请选择 firewalld、nftables 或 iptables", info.Family)
			}
		}
	case "firewalld":
		binName, pkgName = "firewall-cmd", "firewalld"
		if info.InitSystem != "systemd" {
			return nil, "", fmt.Errorf("firewalld 需要 systemd 环境，当前 init 系统为 %s，请选择 nftables、ufw 或 iptables", info.InitSystem)
		}
	case "nftables":
		binName, pkgName = "nft", "nftables"
	case "iptables":
		binName, pkgName = "iptables", "iptables"
	default:
		return nil, "", fmt.Errorf("不支持的防火墙类型 %q（可选: ufw / firewalld / nftables / iptables）", target)
	}

	runner := sysExec.NewRunner(nil)
	var logBuf bytes.Buffer

	// 1. Install package if binary is not present yet
	if _, ok := lookBin(binName); !ok {
		if err := plat.Pkg().Install(ctx, []string{pkgName}, &logBuf); err != nil {
			return nil, logBuf.String(), fmt.Errorf("安装软件包 %s 失败: %w", pkgName, err)
		}
		if _, okAfter := lookBin(binName); !okAfter {
			return nil, logBuf.String(), fmt.Errorf("软件包 %s 安装完成但未找到命令 %s", pkgName, binName)
		}
	}

	// 2. Stop mutually conflicting high-level firewall daemons before switching
	if target != "ufw" {
		if ufwBin, ok := lookBin("ufw"); ok {
			if res, err := runner.Run(ctx, 5*time.Second, ufwBin, "status"); err == nil && strings.Contains(res.Stdout, "Status: active") {
				_, _ = runner.Run(ctx, 15*time.Second, ufwBin, "disable")
				_ = plat.Service().Disable("ufw")
			}
		}
	}
	if target != "firewalld" {
		if fwBin, ok := lookBin("firewall-cmd"); ok {
			if res, err := runner.Run(ctx, 5*time.Second, fwBin, "--state"); err == nil && strings.TrimSpace(res.Stdout) == "running" {
				_ = plat.Service().Stop("firewalld")
				_ = plat.Service().Disable("firewalld")
			}
		}
	}

	// 3. Stage safe anti-lockout TCP ports + saved rules and activate target backend
	backend := NewBackendByName(target, runner)

	switch target {
	case "ufw":
		ufwBin, _ := lookBin("ufw")
		// Stage defaults and safe ports BEFORE running `ufw --force enable` so active SSH/panel sessions never drop
		_, _ = runner.Run(ctx, 10*time.Second, ufwBin, "default", "deny", "incoming")
		_, _ = runner.Run(ctx, 10*time.Second, ufwBin, "default", "allow", "outgoing")
		for _, p := range safeTCPPorts {
			if p > 0 && p <= 65535 {
				_ = backend.AllowPort(p, "tcp")
			}
		}
		for _, r := range savedRules {
			_ = backend.ApplyRule(r)
		}
		if res, err := runner.Run(ctx, 20*time.Second, ufwBin, "--force", "enable"); err != nil {
			return nil, logBuf.String() + "\n" + res.Stderr, fmt.Errorf("启用 UFW 失败: %w", err)
		}
		_ = plat.Service().Enable("ufw")

	case "firewalld":
		// Pre-stage offline ports when firewall-offline-cmd is available so first start immediately allows panel & custom SSH port
		if offBin, ok := lookBin("firewall-offline-cmd"); ok {
			for _, p := range safeTCPPorts {
				if p > 0 && p <= 65535 {
					_, _ = runner.Run(ctx, 10*time.Second, offBin, fmt.Sprintf("--add-port=%d/tcp", p))
				}
			}
		}
		_ = plat.Service().Enable("firewalld")
		if err := plat.Service().Start("firewalld"); err != nil {
			return nil, logBuf.String(), fmt.Errorf("启动 firewalld 服务失败: %w", err)
		}
		for _, p := range safeTCPPorts {
			if p > 0 && p <= 65535 {
				_ = backend.AllowPort(p, "tcp")
			}
		}
		for _, r := range savedRules {
			_ = backend.ApplyRule(r)
		}

	case "nftables":
		nftBin, _ := lookBin("nft")
		if _, err := runner.Run(ctx, 10*time.Second, nftBin, "add", "table", "inet", "zeropanel"); err != nil {
			return nil, logBuf.String(), fmt.Errorf("初始化 nftables 表失败: %w", err)
		}
		_, _ = runner.Run(ctx, 10*time.Second, nftBin, "add", "chain", "inet", "zeropanel", "input", "{ type filter hook input priority -10 ; policy accept ; }")
		_ = plat.Service().Enable("nftables")
		for _, p := range safeTCPPorts {
			if p > 0 && p <= 65535 {
				_ = backend.AllowPort(p, "tcp")
			}
		}
		for _, r := range savedRules {
			_ = backend.ApplyRule(r)
		}

	case "iptables":
		iptBin, _ := lookBin("iptables")
		if _, err := runner.Run(ctx, 10*time.Second, iptBin, "-S"); err != nil {
			return nil, logBuf.String(), fmt.Errorf("访问内核 iptables 失败: %w", err)
		}
		for _, p := range safeTCPPorts {
			if p > 0 && p <= 65535 {
				_ = backend.AllowPort(p, "tcp")
			}
		}
		for _, r := range savedRules {
			_ = backend.ApplyRule(r)
		}
	}

	if mut, ok := plat.(system.FirewallMutable); ok {
		mut.SetFirewall(backend)
	}
	return backend, logBuf.String(), nil
}

// DisableBackend safely pauses/stops the active firewall without flushing unrelated Docker/VPN chains.
func DisableBackend(ctx context.Context, plat system.Platform, savedRules []system.FirewallRuleSpec) error {
	runner := sysExec.NewRunner(nil)
	cur := plat.Firewall().Name()
	switch cur {
	case "ufw":
		if ufwBin, ok := lookBin("ufw"); ok {
			if _, err := runner.Run(ctx, 15*time.Second, ufwBin, "disable"); err != nil {
				return err
			}
		}
		_ = plat.Service().Disable("ufw")
	case "firewalld":
		if err := plat.Service().Stop("firewalld"); err != nil {
			return err
		}
		_ = plat.Service().Disable("firewalld")
	case "nftables":
		if nftBin, ok := lookBin("nft"); ok {
			_, _ = runner.Run(ctx, 10*time.Second, nftBin, "delete", "table", "inet", "zeropanel")
		}
	case "iptables":
		curDriver := NewBackendByName("iptables", runner)
		for _, r := range savedRules {
			_ = curDriver.RemoveRule(r)
		}
	}
	if mut, ok := plat.(system.FirewallMutable); ok {
		mut.SetFirewall(&noopFirewall{})
	}
	return nil
}

func expandRuleSpecs(rule system.FirewallRuleSpec) []system.FirewallRuleSpec {
	if rule.RuleType != "port" {
		return []system.FirewallRuleSpec{rule}
	}
	protos := ExpandProtos(rule.Proto)
	out := make([]system.FirewallRuleSpec, 0, len(protos))
	for _, p := range protos {
		sub := rule
		sub.Proto = p
		out = append(out, sub)
	}
	return out
}

// --- firewalld ---

type firewalldBackend struct {
	runner *sysExec.Runner
}

func (f *firewalldBackend) Name() string { return "firewalld" }

func (f *firewalldBackend) cmdBin() string {
	if b, ok := lookBin("firewall-cmd"); ok {
		return b
	}
	return "firewall-cmd"
}

func (f *firewalldBackend) AllowPort(port int, proto string) error {
	return f.ApplyRule(system.FirewallRuleSpec{
		RuleType:  "port",
		Action:    "allow",
		Proto:     proto,
		PortRange: strconv.Itoa(port),
	})
}

func (f *firewalldBackend) RemovePort(port int, proto string) error {
	return f.RemoveRule(system.FirewallRuleSpec{
		RuleType:  "port",
		Action:    "allow",
		Proto:     proto,
		PortRange: strconv.Itoa(port),
	})
}

func (f *firewalldBackend) ApplyRule(rule system.FirewallRuleSpec) error {
	ctx := context.Background()
	bin := f.cmdBin()
	for _, sub := range expandRuleSpecs(rule) {
		if sub.RuleType == "port" && sub.Action == "allow" && sub.SourceIP == "" {
			spec := fmt.Sprintf("%s/%s", sub.PortRange, defaultProto(sub.Proto))
			if _, err := f.runner.Run(ctx, 15*time.Second, bin, "--permanent", "--add-port="+spec); err != nil {
				return err
			}
		} else {
			rich := buildFirewalldRichRule(sub)
			if _, err := f.runner.Run(ctx, 15*time.Second, bin, "--permanent", "--add-rich-rule="+rich); err != nil {
				return err
			}
		}
	}
	_, err := f.runner.Run(ctx, 15*time.Second, bin, "--reload")
	return err
}

func (f *firewalldBackend) RemoveRule(rule system.FirewallRuleSpec) error {
	ctx := context.Background()
	bin := f.cmdBin()
	for _, sub := range expandRuleSpecs(rule) {
		if sub.RuleType == "port" && sub.Action == "allow" && sub.SourceIP == "" {
			spec := fmt.Sprintf("%s/%s", sub.PortRange, defaultProto(sub.Proto))
			_, _ = f.runner.Run(ctx, 15*time.Second, bin, "--permanent", "--remove-port="+spec)
		} else {
			rich := buildFirewalldRichRule(sub)
			_, _ = f.runner.Run(ctx, 15*time.Second, bin, "--permanent", "--remove-rich-rule="+rich)
		}
	}
	_, err := f.runner.Run(ctx, 15*time.Second, bin, "--reload")
	return err
}

func buildFirewalldRichRule(rule system.FirewallRuleSpec) string {
	family := "ipv4"
	if strings.Contains(rule.SourceIP, ":") {
		family = "ipv6"
	}
	var parts []string
	parts = append(parts, fmt.Sprintf(`rule family="%s"`, family))
	if rule.SourceIP != "" {
		parts = append(parts, fmt.Sprintf(`source address="%s"`, rule.SourceIP))
	}
	if rule.RuleType == "port" && rule.PortRange != "" {
		parts = append(parts, fmt.Sprintf(`port port="%s" protocol="%s"`, rule.PortRange, defaultProto(rule.Proto)))
	}
	if rule.Action == "drop" {
		parts = append(parts, "drop")
	} else {
		parts = append(parts, "accept")
	}
	return strings.Join(parts, " ")
}

// --- ufw ---

type ufwBackend struct {
	runner *sysExec.Runner
}

func (f *ufwBackend) Name() string { return "ufw" }

func (f *ufwBackend) cmdBin() string {
	if b, ok := lookBin("ufw"); ok {
		return b
	}
	return "ufw"
}

func (f *ufwBackend) AllowPort(port int, proto string) error {
	return f.ApplyRule(system.FirewallRuleSpec{
		RuleType:  "port",
		Action:    "allow",
		Proto:     proto,
		PortRange: strconv.Itoa(port),
	})
}

func (f *ufwBackend) RemovePort(port int, proto string) error {
	return f.RemoveRule(system.FirewallRuleSpec{
		RuleType:  "port",
		Action:    "allow",
		Proto:     proto,
		PortRange: strconv.Itoa(port),
	})
}

func (f *ufwBackend) ApplyRule(rule system.FirewallRuleSpec) error {
	bin := f.cmdBin()
	for _, sub := range expandRuleSpecs(rule) {
		args := buildUFWArgs(false, sub)
		if _, err := f.runner.Run(context.Background(), 15*time.Second, bin, args...); err != nil {
			return err
		}
	}
	return nil
}

func (f *ufwBackend) RemoveRule(rule system.FirewallRuleSpec) error {
	bin := f.cmdBin()
	var lastErr error
	anySucceeded := false
	for _, sub := range expandRuleSpecs(rule) {
		args := buildUFWArgs(true, sub)
		if _, err := f.runner.Run(context.Background(), 15*time.Second, bin, args...); err != nil {
			lastErr = err
		} else {
			anySucceeded = true
		}
	}
	// Also clean up bare dual-proto UFW rules added via CLI (`ufw allow 443` without `/tcp` or `/udp`).
	if rule.RuleType == "port" && (rule.Proto == "tcp+udp" || !anySucceeded) {
		bareArgs := buildUFWBarePortArgs(true, rule)
		if len(bareArgs) > 0 {
			if _, err := f.runner.Run(context.Background(), 15*time.Second, bin, bareArgs...); err == nil {
				anySucceeded = true
			}
		}
	}
	if anySucceeded {
		return nil
	}
	return lastErr
}

func buildUFWBarePortArgs(del bool, rule system.FirewallRuleSpec) []string {
	if rule.RuleType != "port" || rule.PortRange == "" {
		return nil
	}
	verb := "allow"
	if rule.Action == "drop" {
		verb = "deny"
	}
	var args []string
	if del {
		args = append(args, "delete")
	}
	args = append(args, verb)
	portExpr := strings.ReplaceAll(rule.PortRange, "-", ":")
	if rule.SourceIP != "" {
		args = append(args, "from", rule.SourceIP, "to", "any", "port", portExpr)
	} else {
		args = append(args, portExpr)
	}
	return args
}

func buildUFWArgs(del bool, rule system.FirewallRuleSpec) []string {
	verb := "allow"
	if rule.Action == "drop" {
		verb = "deny"
	}
	var args []string
	if del {
		args = append(args, "delete")
	}
	args = append(args, verb)
	portExpr := strings.ReplaceAll(rule.PortRange, "-", ":")
	if rule.SourceIP != "" {
		args = append(args, "from", rule.SourceIP)
		if rule.RuleType == "port" && portExpr != "" {
			args = append(args, "to", "any", "port", portExpr, "proto", defaultProto(rule.Proto))
		}
	} else if rule.RuleType == "port" && portExpr != "" {
		args = append(args, fmt.Sprintf("%s/%s", portExpr, defaultProto(rule.Proto)))
	}
	return args
}

// --- nftables ---

type nftBackend struct {
	runner *sysExec.Runner
}

func (f *nftBackend) Name() string { return "nftables" }

func (f *nftBackend) cmdBin() string {
	if b, ok := lookBin("nft"); ok {
		return b
	}
	return "nft"
}

func nftRuleTag(sub system.FirewallRuleSpec) string {
	src := sub.SourceIP
	if src == "" {
		src = "any"
	}
	pr := sub.PortRange
	if pr == "" {
		pr = "all"
	}
	proto := defaultProto(sub.Proto)
	if sub.RuleType != "port" {
		proto = "ip"
	}
	return fmt.Sprintf("zp:%s:%s:%s:%s:%s", sub.RuleType, sub.Action, proto, pr, src)
}

func (f *nftBackend) AllowPort(port int, proto string) error {
	return f.ApplyRule(system.FirewallRuleSpec{
		RuleType:  "port",
		Action:    "allow",
		Proto:     proto,
		PortRange: strconv.Itoa(port),
	})
}

func (f *nftBackend) RemovePort(port int, proto string) error {
	return f.RemoveRule(system.FirewallRuleSpec{
		RuleType:  "port",
		Action:    "allow",
		Proto:     proto,
		PortRange: strconv.Itoa(port),
	})
}

func (f *nftBackend) ApplyRule(rule system.FirewallRuleSpec) error {
	ctx := context.Background()
	bin := f.cmdBin()
	_, _ = f.runner.Run(ctx, 10*time.Second, bin, "add", "table", "inet", "zeropanel")
	_, _ = f.runner.Run(ctx, 10*time.Second, bin, "add", "chain", "inet", "zeropanel", "input", "{ type filter hook input priority -10 ; policy accept ; }")

	existingOut := ""
	if res, err := f.runner.Run(ctx, 10*time.Second, bin, "-a", "list", "chain", "inet", "zeropanel", "input"); err == nil {
		existingOut = res.Stdout
	}

	for _, sub := range expandRuleSpecs(rule) {
		tag := nftRuleTag(sub)
		if existingOut != "" && strings.Contains(existingOut, `comment "`+tag+`"`) {
			continue
		}
		verdict := "accept"
		if sub.Action == "drop" {
			verdict = "drop"
		}
		args := []string{"add", "rule", "inet", "zeropanel", "input"}
		if sub.SourceIP != "" {
			ipFamily := "ip"
			if strings.Contains(sub.SourceIP, ":") {
				ipFamily = "ip6"
			}
			args = append(args, ipFamily, "saddr", sub.SourceIP)
		}
		if sub.RuleType == "port" && sub.PortRange != "" {
			args = append(args, defaultProto(sub.Proto), "dport", sub.PortRange)
		}
		args = append(args, verdict, "comment", fmt.Sprintf("%q", tag))
		if _, err := f.runner.Run(ctx, 10*time.Second, bin, args...); err != nil {
			return err
		}
	}
	return nil
}

func (f *nftBackend) RemoveRule(rule system.FirewallRuleSpec) error {
	ctx := context.Background()
	bin := f.cmdBin()
	zpOut := ""
	if res, err := f.runner.Run(ctx, 10*time.Second, bin, "-a", "list", "chain", "inet", "zeropanel", "input"); err == nil && res != nil {
		zpOut = res.Stdout
	}

	var allRulesetWithHandles string
	loadedAllHandles := false

	for _, sub := range expandRuleSpecs(rule) {
		deletedAny := false
		if zpOut != "" {
			tag := `comment "` + nftRuleTag(sub) + `"`
			for _, line := range strings.Split(zpOut, "\n") {
				if strings.Contains(line, tag) {
					if m := nftHandleRe.FindStringSubmatch(strings.TrimSpace(line)); len(m) == 2 {
						if _, err := f.runner.Run(ctx, 10*time.Second, bin, "delete", "rule", "inet", "zeropanel", "input", "handle", m[1]); err == nil {
							deletedAny = true
						}
					}
				}
			}
		}

		// Also remove standalone pre-existing nftables rules imported from other tables/chains (e.g. `inet filter input`).
		if !deletedAny {
			if !loadedAllHandles {
				loadedAllHandles = true
				if resAll, errAll := f.runner.Run(ctx, 10*time.Second, bin, "-a", "list", "ruleset"); errAll == nil && resAll != nil {
					allRulesetWithHandles = resAll.Stdout
				}
			}
			if allRulesetWithHandles != "" {
				for _, ref := range FindStandaloneNftRuleHandles(allRulesetWithHandles, sub) {
					if _, err := f.runner.Run(ctx, 10*time.Second, bin, "delete", "rule", ref.Family, ref.Table, ref.Chain, "handle", ref.Handle); err == nil {
						deletedAny = true
					}
				}
			}
		}

		// If the rule originated from coexisting iptables / ip6tables INPUT (`iptables-nft`), clean it up there as well.
		if !deletedAny {
			iptCmd := "iptables"
			if strings.Contains(sub.SourceIP, ":") {
				iptCmd = "ip6tables"
			}
			if iptBin, ok := lookBin(iptCmd); ok {
				for i := 0; i < 3; i++ {
					if _, err := f.runner.Run(ctx, 5*time.Second, iptBin, buildIptablesArgs("-D", sub)...); err != nil {
						break
					}
				}
			}
		}
	}
	return nil
}

// --- iptables ---

type iptablesBackend struct {
	runner *sysExec.Runner
}

func (f *iptablesBackend) Name() string { return "iptables" }

func (f *iptablesBackend) cmdBin() string {
	if b, ok := lookBin("iptables"); ok {
		return b
	}
	return "iptables"
}

func (f *iptablesBackend) AllowPort(port int, proto string) error {
	return f.ApplyRule(system.FirewallRuleSpec{
		RuleType:  "port",
		Action:    "allow",
		Proto:     proto,
		PortRange: strconv.Itoa(port),
	})
}

func (f *iptablesBackend) RemovePort(port int, proto string) error {
	return f.RemoveRule(system.FirewallRuleSpec{
		RuleType:  "port",
		Action:    "allow",
		Proto:     proto,
		PortRange: strconv.Itoa(port),
	})
}

func (f *iptablesBackend) ApplyRule(rule system.FirewallRuleSpec) error {
	ctx := context.Background()
	bin := f.cmdBin()
	for _, sub := range expandRuleSpecs(rule) {
		if _, err := f.runner.Run(ctx, 5*time.Second, bin, buildIptablesArgs("-C", sub)...); err == nil {
			continue // already present
		}
		if _, err := f.runner.Run(ctx, 10*time.Second, bin, buildIptablesArgs("-I", sub)...); err != nil {
			return err
		}
	}
	return nil
}

func (f *iptablesBackend) RemoveRule(rule system.FirewallRuleSpec) error {
	ctx := context.Background()
	bin := f.cmdBin()
	for _, sub := range expandRuleSpecs(rule) {
		for i := 0; i < 3; i++ {
			if _, err := f.runner.Run(ctx, 10*time.Second, bin, buildIptablesArgs("-D", sub)...); err != nil {
				break
			}
		}
	}
	return nil
}

func buildIptablesArgs(op string, rule system.FirewallRuleSpec) []string {
	args := []string{op, "INPUT"}
	if rule.SourceIP != "" {
		args = append(args, "-s", rule.SourceIP)
	}
	if rule.RuleType == "port" && rule.PortRange != "" {
		p := defaultProto(rule.Proto)
		args = append(args, "-p", p, "--dport", strings.ReplaceAll(rule.PortRange, "-", ":"))
	}
	target := "ACCEPT"
	if rule.Action == "drop" {
		target = "DROP"
	}
	args = append(args, "-j", target)
	return args
}

// --- noop ---

type noopFirewall struct{}

func (f *noopFirewall) Name() string                                  { return "none" }
func (f *noopFirewall) AllowPort(port int, proto string) error        { return nil }
func (f *noopFirewall) RemovePort(port int, proto string) error       { return nil }
func (f *noopFirewall) ApplyRule(rule system.FirewallRuleSpec) error  { return nil }
func (f *noopFirewall) RemoveRule(rule system.FirewallRuleSpec) error { return nil }

func defaultProto(p string) string {
	p = strings.ToLower(strings.TrimSpace(p))
	if p == "udp" {
		return "udp"
	}
	return "tcp"
}
