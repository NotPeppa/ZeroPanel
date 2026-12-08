package firewall

import (
	"bufio"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net"
	"net/http"
	"os"
	"path/filepath"
	"regexp"
	"sort"
	"strconv"
	"strings"

	gopsnet "github.com/shirou/gopsutil/v4/net"
	"github.com/shirou/gopsutil/v4/process"

	"github.com/NotPeppa/ZeroPanel/internal/config"
	"github.com/NotPeppa/ZeroPanel/internal/ipc"
	"github.com/NotPeppa/ZeroPanel/internal/store"
	"github.com/NotPeppa/ZeroPanel/internal/system"
	sysExec "github.com/NotPeppa/ZeroPanel/internal/system/exec"
	"github.com/NotPeppa/ZeroPanel/internal/system/fw"
	"github.com/NotPeppa/ZeroPanel/internal/system/repo"
)

var (
	portRangeRe     = regexp.MustCompile(`^(\d{1,5})(?:-(\d{1,5}))?$`)
	selinuxIdentRe  = regexp.MustCompile(`^[a-zA-Z0-9_]{2,64}$`)
)

type Module struct {
	plat  system.Platform
	cfg   *config.Config
	store *store.Store
}

func New(plat system.Platform, cfg *config.Config, st *store.Store) *Module {
	return &Module{plat: plat, cfg: cfg, store: st}
}

func (m *Module) ID() string                                { return "firewall" }
func (m *Module) Name() string                              { return "防火墙与系统安全" }
func (m *Module) Available(p system.Platform) (bool, string) { return true, "" }
func (m *Module) Start(ctx context.Context) error           { return nil }
func (m *Module) Stop(ctx context.Context) error            { return nil }

func (m *Module) Register(mux *http.ServeMux) {
	// Firewall status, raw ruleset inspection, backend install/switch/disable & rules
	mux.HandleFunc("GET /api/v1/nodes/{node}/firewall", m.handleGetFirewall)
	mux.HandleFunc("GET /api/v1/nodes/{node}/firewall/raw", m.handleGetRawFirewall)
	mux.HandleFunc("POST /api/v1/nodes/{node}/firewall/activate", m.handleActivateFirewall)
	mux.HandleFunc("POST /api/v1/nodes/{node}/firewall/disable", m.handleDisableFirewall)
	mux.HandleFunc("POST /api/v1/nodes/{node}/firewall/rules", m.handleCreateRule)
	mux.HandleFunc("DELETE /api/v1/nodes/{node}/firewall/rules/{id}", m.handleDeleteRule)

	// SELinux management (hidden on Alpine per §16)
	mux.HandleFunc("GET /api/v1/nodes/{node}/selinux", m.handleGetSELinux)
	mux.HandleFunc("POST /api/v1/nodes/{node}/selinux/port", m.handleSELinuxPort)
	mux.HandleFunc("POST /api/v1/nodes/{node}/selinux/boolean", m.handleSELinuxBoolean)

	// Software Repository Trust & L3 Consent (§8.1.1)
	mux.HandleFunc("GET /api/v1/nodes/{node}/repos", m.handleListRepos)
	mux.HandleFunc("POST /api/v1/nodes/{node}/repos/consent", m.handleConsentRepo)
	mux.HandleFunc("POST /api/v1/nodes/{node}/repos/check", m.handleCheckRepo)
}

func (m *Module) handleGetFirewall(w http.ResponseWriter, r *http.Request) {
	info := m.plat.Info()
	// Re-probe if Linux root so out-of-band SSH changes to ufw/firewalld are reflected immediately
	if info.OS == "linux" && os.Geteuid() == 0 {
		detected := fw.Detect(sysExec.NewRunner(nil))
		if mut, ok := m.plat.(system.FirewallMutable); ok {
			mut.SetFirewall(detected)
		}
	}

	backendName := m.plat.Firewall().Name()
	sshPorts := detectSSHPorts()

	var syncWarning, inputPolicy string
	if info.OS == "linux" && os.Geteuid() == 0 && backendName != "" && backendName != "none" {
		pol, syncErr := m.syncLiveOSRules(r.Context(), backendName, sshPorts)
		inputPolicy = pol
		if syncErr != nil {
			syncWarning = syncErr.Error()
		}
	}

	rules, err := m.store.ListFirewallRules(r.Context())
	if err != nil {
		writeErr(w, http.StatusInternalServerError, "DB_ERROR", err.Error(), nil)
		return
	}
	if rules == nil {
		rules = []store.FirewallRule{}
	}
	writeJSON(w, http.StatusOK, map[string]any{
		"backend":       backendName,
		"input_policy":  inputPolicy,
		"sync_warning":  syncWarning,
		"os":            info.OS,
		"distro_family": info.Family,
		"node_role":     m.cfg.Node.Role,
		"panel_port":    m.cfg.Server.Port,
		"ssh_ports":     sshPorts,
		"candidates":    fw.ListCandidates(info),
		"rules":         rules,
	})
}

func (m *Module) handleGetRawFirewall(w http.ResponseWriter, r *http.Request) {
	info := m.plat.Info()
	backendName := m.plat.Firewall().Name()
	if info.OS != "linux" || backendName == "" || backendName == "none" {
		writeJSON(w, http.StatusOK, map[string]any{
			"backend":      backendName,
			"input_policy": "",
			"raw":          "",
		})
		return
	}
	raw, policy, err := fw.ReadRawRuleset(r.Context(), backendName, nil)
	if err != nil {
		writeErr(w, http.StatusInternalServerError, "FW_RAW_READ_FAILED", err.Error(), nil)
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{
		"backend":      backendName,
		"input_policy": policy,
		"raw":          raw,
	})
}

func (m *Module) handleActivateFirewall(w http.ResponseWriter, r *http.Request) {
	var req struct {
		Backend string `json:"backend"` // "ufw" | "firewalld" | "nftables" | "iptables"
	}
	if err := json.NewDecoder(http.MaxBytesReader(w, r.Body, 4096)).Decode(&req); err != nil {
		writeErr(w, http.StatusBadRequest, "INVALID_JSON", "请求格式无效", nil)
		return
	}
	target := strings.ToLower(strings.TrimSpace(req.Backend))
	if target == "" {
		writeErr(w, http.StatusBadRequest, "MISSING_BACKEND", "请选择要安装或启用的防火墙类型", nil)
		return
	}
	if m.plat.Info().OS != "linux" {
		writeErr(w, http.StatusBadRequest, "UNSUPPORTED_OS", fmt.Sprintf("当前系统 (%s) 不支持安装 Linux 防火墙组件", m.plat.Info().OS), nil)
		return
	}
	if os.Geteuid() != 0 {
		writeErr(w, http.StatusForbidden, "ROOT_REQUIRED", "需要以 root 权限运行面板才能安装或启用系统防火墙", nil)
		return
	}

	ctx := r.Context()
	existingRules, _ := m.store.ListFirewallRules(ctx)
	specs := make([]system.FirewallRuleSpec, 0, len(existingRules))
	for _, er := range existingRules {
		specs = append(specs, system.FirewallRuleSpec{
			RuleType:  er.RuleType,
			Action:    er.Action,
			Proto:     er.Proto,
			PortRange: er.PortRange,
			SourceIP:  er.SourceIP,
		})
	}

	sshPorts := detectSSHPorts()
	safePortSet := make(map[int]string)
	for _, sp := range sshPorts {
		if sp > 0 && sp <= 65535 {
			safePortSet[sp] = "SSH 远程连接保护"
		}
	}
	if m.cfg.Node.Role != "agent" && m.cfg.Server.Port > 0 {
		safePortSet[m.cfg.Server.Port] = "ZeroPanel 面板端口"
	}
	safePorts := make([]int, 0, len(safePortSet))
	for p := range safePortSet {
		safePorts = append(safePorts, p)
	}
	sort.Ints(safePorts)

	activeFW, installLog, err := fw.ActivateBackend(ctx, m.plat, target, safePorts, specs)
	if err != nil {
		m.audit(r, "firewall.activate", target, "failed", err.Error())
		writeErr(w, http.StatusInternalServerError, "FW_ACTIVATE_FAILED", err.Error(), map[string]any{
			"log": installLog,
		})
		return
	}

	// Ensure safe anti-lockout ports are also recorded in SQLite so the admin sees them in the rules table
	for _, p := range safePorts {
		if !hasAllowRuleForTCPPort(existingRules, p) {
			_, _ = m.store.CreateFirewallRule(ctx, &store.FirewallRule{
				RuleType:  "port",
				Action:    "allow",
				Proto:     "tcp",
				PortRange: strconv.Itoa(p),
				Remark:    safePortSet[p],
			})
		}
	}

	m.audit(r, "firewall.activate", activeFW.Name(), "success", fmt.Sprintf("safe_ports=%v", safePorts))
	writeJSON(w, http.StatusOK, map[string]any{
		"backend":    activeFW.Name(),
		"safe_ports": safePorts,
		"log":        installLog,
	})
}

func (m *Module) handleDisableFirewall(w http.ResponseWriter, r *http.Request) {
	if m.plat.Info().OS != "linux" {
		writeErr(w, http.StatusBadRequest, "UNSUPPORTED_OS", "当前非 Linux 环境无活动的内核防火墙", nil)
		return
	}
	if os.Geteuid() != 0 {
		writeErr(w, http.StatusForbidden, "ROOT_REQUIRED", "需要以 root 权限运行面板才能停用系统防火墙", nil)
		return
	}
	ctx := r.Context()
	prev := m.plat.Firewall().Name()
	existingRules, _ := m.store.ListFirewallRules(ctx)
	specs := make([]system.FirewallRuleSpec, 0, len(existingRules))
	for _, er := range existingRules {
		specs = append(specs, system.FirewallRuleSpec{
			RuleType:  er.RuleType,
			Action:    er.Action,
			Proto:     er.Proto,
			PortRange: er.PortRange,
			SourceIP:  er.SourceIP,
		})
	}
	if err := fw.DisableBackend(ctx, m.plat, specs); err != nil {
		m.audit(r, "firewall.disable", prev, "failed", err.Error())
		writeErr(w, http.StatusInternalServerError, "FW_DISABLE_FAILED", err.Error(), nil)
		return
	}
	m.audit(r, "firewall.disable", prev, "success", "")
	writeJSON(w, http.StatusOK, map[string]any{"backend": "none"})
}

func (m *Module) handleCreateRule(w http.ResponseWriter, r *http.Request) {
	var req struct {
		RuleType  string `json:"rule_type"`  // "port" | "ip"
		Action    string `json:"action"`     // "allow" | "drop"
		Proto     string `json:"proto"`      // "tcp" | "udp"
		PortRange string `json:"port_range"` // "80" or "8000-8010"
		SourceIP  string `json:"source_ip"`
		Remark    string `json:"remark"`
	}
	if err := json.NewDecoder(http.MaxBytesReader(w, r.Body, 16384)).Decode(&req); err != nil {
		writeErr(w, http.StatusBadRequest, "INVALID_JSON", "请求格式无效", nil)
		return
	}

	req.RuleType = strings.ToLower(strings.TrimSpace(req.RuleType))
	req.Action = strings.ToLower(strings.TrimSpace(req.Action))
	req.Proto = strings.ToLower(strings.TrimSpace(req.Proto))
	req.PortRange = strings.TrimSpace(req.PortRange)
	req.SourceIP = strings.TrimSpace(req.SourceIP)
	req.Remark = strings.TrimSpace(req.Remark)

	if req.RuleType != "port" && req.RuleType != "ip" {
		writeErr(w, http.StatusBadRequest, "INVALID_RULE_TYPE", "rule_type 必须为 port 或 ip", nil)
		return
	}
	if req.Action != "allow" && req.Action != "drop" {
		writeErr(w, http.StatusBadRequest, "INVALID_ACTION", "action 必须为 allow 或 drop", nil)
		return
	}
	if req.RuleType == "port" {
		normProto, err := fw.NormalizeProto(req.Proto)
		if err != nil {
			writeErr(w, http.StatusBadRequest, "INVALID_PROTO", err.Error(), nil)
			return
		}
		req.Proto = normProto
		if err := validatePortRange(req.PortRange); err != nil {
			writeErr(w, http.StatusBadRequest, "INVALID_PORT_RANGE", err.Error(), nil)
			return
		}
	} else {
		req.Proto = "tcp"
		req.PortRange = ""
		if req.SourceIP == "" {
			writeErr(w, http.StatusBadRequest, "MISSING_SOURCE_IP", "IP 规则必须填写源 IP 或 CIDR", nil)
			return
		}
	}

	if req.SourceIP != "" {
		if strings.Contains(req.SourceIP, "/") {
			if _, _, err := net.ParseCIDR(req.SourceIP); err != nil {
				writeErr(w, http.StatusBadRequest, "INVALID_CIDR", fmt.Sprintf("无效 CIDR %q", req.SourceIP), nil)
				return
			}
		} else if net.ParseIP(req.SourceIP) == nil {
			writeErr(w, http.StatusBadRequest, "INVALID_IP", fmt.Sprintf("无效 IP %q", req.SourceIP), nil)
			return
		}
	}

	// Self-lockout prevention: never allow dropping current panel port, global SSH port, or current admin IP
	claims, _ := ipc.ClaimsFromContext(r.Context())
	if req.Action == "drop" {
		if req.RuleType == "port" && fw.ProtoIncludesTCP(req.Proto) {
			if m.cfg.Node.Role != "agent" && portRangeContains(req.PortRange, m.cfg.Server.Port) {
				writeErr(w, http.StatusBadRequest, "SELF_LOCKOUT_PREVENTED",
					fmt.Sprintf("禁止封禁面板当前监听端口 (%d/tcp)，以免将自己锁在门外", m.cfg.Server.Port), nil)
				return
			}
			if req.SourceIP == "" {
				for _, sp := range detectSSHPorts() {
					if portRangeContains(req.PortRange, sp) {
						writeErr(w, http.StatusBadRequest, "SELF_LOCKOUT_PREVENTED",
							fmt.Sprintf("禁止无条件全局封禁当前 SSH 端口 (%d/tcp)，以免服务器失联", sp), nil)
						return
					}
				}
			}
		}
		if claims != nil && ipMatchesSource(claims.ClientIP, req.SourceIP) {
			writeErr(w, http.StatusBadRequest, "SELF_LOCKOUT_PREVENTED",
				fmt.Sprintf("禁止封禁当前登录客户端 IP (%s)", claims.ClientIP), nil)
			return
		}
	}

	spec := system.FirewallRuleSpec{
		RuleType:  req.RuleType,
		Action:    req.Action,
		Proto:     req.Proto,
		PortRange: req.PortRange,
		SourceIP:  req.SourceIP,
	}
	if os.Geteuid() == 0 {
		if err := m.plat.Firewall().ApplyRule(spec); err != nil {
			writeErr(w, http.StatusInternalServerError, "FW_APPLY_FAILED", err.Error(), nil)
			return
		}
	}

	saved, err := m.store.CreateFirewallRule(r.Context(), &store.FirewallRule{
		RuleType:  req.RuleType,
		Action:    req.Action,
		Proto:     req.Proto,
		PortRange: req.PortRange,
		SourceIP:  req.SourceIP,
		Remark:    req.Remark,
	})
	if err != nil {
		writeErr(w, http.StatusInternalServerError, "DB_ERROR", err.Error(), nil)
		return
	}

	target := req.PortRange + "/" + req.Proto
	if req.RuleType == "ip" {
		target = req.SourceIP
	}
	m.audit(r, "firewall.add_rule", target, "success", "action="+req.Action)
	writeJSON(w, http.StatusCreated, map[string]any{"item": saved})
}

func (m *Module) handleDeleteRule(w http.ResponseWriter, r *http.Request) {
	id, err := strconv.ParseInt(r.PathValue("id"), 10, 64)
	if err != nil {
		writeErr(w, http.StatusBadRequest, "INVALID_ID", "无效规则 ID", nil)
		return
	}
	rule, err := m.store.GetFirewallRule(r.Context(), id)
	if err != nil {
		writeErr(w, http.StatusNotFound, "RULE_NOT_FOUND", "防火墙规则不存在", nil)
		return
	}

	// Self-lockout guard on delete: when firewall is active, prevent deleting the last global allow rule covering Panel or SSH TCP ports.
	if os.Geteuid() == 0 && m.plat.Firewall().Name() != "none" &&
		rule.RuleType == "port" && rule.Action == "allow" && rule.SourceIP == "" && fw.ProtoIncludesTCP(rule.Proto) {
		allRules, _ := m.store.ListFirewallRules(r.Context())
		var remaining []store.FirewallRule
		for _, er := range allRules {
			if er.ID != rule.ID {
				remaining = append(remaining, er)
			}
		}
		if m.cfg.Node.Role != "agent" && m.cfg.Server.Port > 0 &&
			portRangeContains(rule.PortRange, m.cfg.Server.Port) &&
			!hasAllowRuleForTCPPort(remaining, m.cfg.Server.Port) {
			writeErr(w, http.StatusBadRequest, "SELF_LOCKOUT_PREVENTED",
				fmt.Sprintf("当前防火墙正在运行，禁止删除唯一的面板端口 (%d/tcp) 放行规则，以免面板失联", m.cfg.Server.Port), nil)
			return
		}
		for _, sp := range detectSSHPorts() {
			if portRangeContains(rule.PortRange, sp) && !hasAllowRuleForTCPPort(remaining, sp) {
				writeErr(w, http.StatusBadRequest, "SELF_LOCKOUT_PREVENTED",
					fmt.Sprintf("当前防火墙正在运行，禁止删除唯一的 SSH 端口 (%d/tcp) 放行规则，以免服务器失联", sp), nil)
				return
			}
		}
	}

	if os.Geteuid() == 0 {
		_ = m.plat.Firewall().RemoveRule(system.FirewallRuleSpec{
			RuleType:  rule.RuleType,
			Action:    rule.Action,
			Proto:     rule.Proto,
			PortRange: rule.PortRange,
			SourceIP:  rule.SourceIP,
		})
	}
	if err := m.store.DeleteFirewallRule(r.Context(), id); err != nil {
		writeErr(w, http.StatusInternalServerError, "DB_ERROR", err.Error(), nil)
		return
	}
	m.audit(r, "firewall.delete_rule", strconv.FormatInt(id, 10), "success", "")
	writeJSON(w, http.StatusOK, map[string]any{"deleted": true})
}

// --- SELinux (§16: hidden on Alpine) ---

func (m *Module) handleGetSELinux(w http.ResponseWriter, r *http.Request) {
	info := m.plat.Info()
	mac := m.plat.MAC()
	applicable := info.Family != "alpine" && mac.Name() == "selinux"
	boolNames := []string{
		"httpd_can_network_connect",
		"httpd_can_network_relay",
		"httpd_unified",
	}
	var bools map[string]bool
	if applicable {
		bools = mac.GetBooleans(boolNames)
	} else {
		bools = map[string]bool{}
	}
	writeJSON(w, http.StatusOK, map[string]any{
		"applicable": applicable,
		"family":     info.Family,
		"mode":       mac.Mode(),
		"enforcing":  mac.Enforcing(),
		"booleans":   bools,
	})
}

func (m *Module) handleSELinuxPort(w http.ResponseWriter, r *http.Request) {
	var req struct {
		Port  int    `json:"port"`
		Proto string `json:"proto"`
		Type  string `json:"type"`
	}
	if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
		writeErr(w, http.StatusBadRequest, "INVALID_JSON", err.Error(), nil)
		return
	}
	if req.Port < 1 || req.Port > 65535 || !selinuxIdentRe.MatchString(req.Type) {
		writeErr(w, http.StatusBadRequest, "INVALID_PARAMS", "无效端口或 SELinux 类型名", nil)
		return
	}
	if err := m.plat.MAC().AllowPort(req.Port, req.Proto, req.Type); err != nil {
		writeErr(w, http.StatusBadRequest, "SELINUX_PORT_FAILED", err.Error(), nil)
		return
	}
	m.audit(r, "selinux.allow_port", fmt.Sprintf("%d/%s", req.Port, req.Proto), "success", "type="+req.Type)
	writeJSON(w, http.StatusOK, map[string]any{"ok": true})
}

func (m *Module) handleSELinuxBoolean(w http.ResponseWriter, r *http.Request) {
	var req struct {
		Name  string `json:"name"`
		Value bool   `json:"value"`
	}
	if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
		writeErr(w, http.StatusBadRequest, "INVALID_JSON", err.Error(), nil)
		return
	}
	if !selinuxIdentRe.MatchString(req.Name) {
		writeErr(w, http.StatusBadRequest, "INVALID_BOOLEAN", "无效的 SELinux 布尔值名称", nil)
		return
	}
	if err := m.plat.MAC().SetBoolean(req.Name, req.Value); err != nil {
		writeErr(w, http.StatusBadRequest, "SELINUX_BOOL_FAILED", err.Error(), nil)
		return
	}
	m.audit(r, "selinux.set_boolean", req.Name, "success", fmt.Sprintf("value=%v", req.Value))
	writeJSON(w, http.StatusOK, map[string]any{"ok": true})
}

// --- Software Repository Trust & L3 Consent (§8.1.1) ---

func (m *Module) handleListRepos(w http.ResponseWriter, r *http.Request) {
	ctx := r.Context()
	policy, err := m.store.GetSetting(ctx, "repo_policy")
	if err != nil || policy == "" {
		policy = "all"
	}
	consents, _ := m.store.ListRepoConsents(ctx)
	consentMap := make(map[string]store.RepoConsent, len(consents))
	for _, c := range consents {
		consentMap[c.RepoID] = c
	}

	family := m.plat.Info().Family
	type repoView struct {
		system.RepoSpec
		Applicable  bool   `json:"applicable"`
		Consented   bool   `json:"consented"`
		ConsentedBy string `json:"consented_by,omitempty"`
		BlockedByL1 bool   `json:"blocked_by_distro_only"`
	}
	var out []repoView
	for _, item := range repo.Catalog {
		app := item.Family == "all" || item.Family == family || family == "darwin"
		c, hasC := consentMap[item.ID]
		out = append(out, repoView{
			RepoSpec:    item,
			Applicable:  app,
			Consented:   item.Trust != system.TrustL3Community || hasC,
			ConsentedBy: c.ConsentedBy,
			BlockedByL1: policy == "distro_only" && item.Trust != system.TrustL1Distro,
		})
	}
	writeJSON(w, http.StatusOK, map[string]any{
		"repo_policy": policy,
		"items":       out,
	})
}

func (m *Module) handleConsentRepo(w http.ResponseWriter, r *http.Request) {
	var req struct {
		RepoID string `json:"repo_id"`
	}
	if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
		writeErr(w, http.StatusBadRequest, "INVALID_JSON", err.Error(), nil)
		return
	}
	spec, ok := repo.Lookup(strings.TrimSpace(req.RepoID))
	if !ok {
		writeErr(w, http.StatusNotFound, "UNKNOWN_REPO", "未知软件源", nil)
		return
	}
	actor, ip := m.actorIP(r)
	if err := m.store.GrantRepoConsent(r.Context(), spec.ID, actor); err != nil {
		writeErr(w, http.StatusInternalServerError, "DB_ERROR", err.Error(), nil)
		return
	}
	_ = m.store.WriteAudit(r.Context(), actor, ip, "repo.consent", spec.ID, "success", spec.Name)
	writeJSON(w, http.StatusOK, map[string]any{"consented": true, "repo_id": spec.ID})
}

func (m *Module) handleCheckRepo(w http.ResponseWriter, r *http.Request) {
	var req struct {
		RepoID      string   `json:"repo_id"`
		AcceptRepos []string `json:"accept_repos"`
	}
	if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
		writeErr(w, http.StatusBadRequest, "INVALID_JSON", err.Error(), nil)
		return
	}
	actor, ip := m.actorIP(r)
	spec, err := repo.VerifyRepoAllowed(r.Context(), m.store, actor, ip, strings.TrimSpace(req.RepoID), req.AcceptRepos)
	if err != nil {
		var consentErr *repo.ConsentRequiredError
		if errors.As(err, &consentErr) {
			// Exact §8.1.1 contract: 409 REPO_CONSENT_REQUIRED with repo metadata
			writeErr(w, http.StatusConflict, "REPO_CONSENT_REQUIRED", consentErr.Error(), map[string]any{
				"repo": consentErr.Repo,
			})
			return
		}
		if errors.Is(err, repo.ErrDistroOnlyPolicy) {
			writeErr(w, http.StatusForbidden, "REPO_POLICY_BLOCKED", err.Error(), nil)
			return
		}
		writeErr(w, http.StatusBadRequest, "REPO_CHECK_FAILED", err.Error(), nil)
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"allowed": true, "repo": spec})
}

func validatePortRange(s string) error {
	m := portRangeRe.FindStringSubmatch(s)
	if m == nil {
		return fmt.Errorf("无效端口格式 %q (示例: 80 或 8000-8010)", s)
	}
	p1, _ := strconv.Atoi(m[1])
	if p1 < 1 || p1 > 65535 {
		return fmt.Errorf("端口号 %d 超出 1-65535 范围", p1)
	}
	if m[2] != "" {
		p2, _ := strconv.Atoi(m[2])
		if p2 < p1 || p2 > 65535 {
			return fmt.Errorf("无效端口区间 %d-%d", p1, p2)
		}
	}
	return nil
}

func portRangeContains(portRange string, targetPort int) bool {
	m := portRangeRe.FindStringSubmatch(portRange)
	if m == nil {
		return false
	}
	p1, _ := strconv.Atoi(m[1])
	p2 := p1
	if m[2] != "" {
		p2, _ = strconv.Atoi(m[2])
	}
	return targetPort >= p1 && targetPort <= p2
}

func hasAllowRuleForTCPPort(rules []store.FirewallRule, port int) bool {
	for _, r := range rules {
		if r.RuleType == "port" && r.Action == "allow" && r.SourceIP == "" && fw.ProtoIncludesTCP(r.Proto) && portRangeContains(r.PortRange, port) {
			return true
		}
	}
	return false
}

// syncLiveOSRules discovers pre-existing or out-of-band CLI rules from the active OS firewall,
// imports any uncovered rules into SQLite, and prunes stale rows that were removed out-of-band via CLI.
func (m *Module) syncLiveOSRules(ctx context.Context, backendName string, sshPorts []int) (string, error) {
	discovered, inputPolicy, err := fw.DiscoverLiveRulesWithPolicy(ctx, backendName, nil)
	if err != nil {
		return inputPolicy, err
	}
	existing, err := m.store.ListFirewallRules(ctx)
	if err != nil {
		return inputPolicy, err
	}

	makeKey := func(ruleType, action, singleProto, portRange, sourceIP string) string {
		if ruleType != "port" {
			singleProto = "ip"
			portRange = ""
		}
		return fmt.Sprintf("%s|%s|%s|%s|%s",
			strings.ToLower(ruleType),
			strings.ToLower(action),
			strings.ToLower(singleProto),
			strings.TrimSpace(portRange),
			strings.TrimSpace(sourceIP),
		)
	}

	liveSet := make(map[string]struct{}, len(discovered)*2)
	for _, d := range discovered {
		sp := d.Spec
		if sp.RuleType == "port" {
			for _, p := range fw.ExpandProtos(sp.Proto) {
				liveSet[makeKey("port", sp.Action, p, sp.PortRange, sp.SourceIP)] = struct{}{}
			}
		} else if sp.RuleType == "ip" && sp.SourceIP != "" {
			liveSet[makeKey("ip", sp.Action, "ip", "", sp.SourceIP)] = struct{}{}
		}
	}

	// Prune SQLite rows that were deleted out-of-band via CLI while the firewall daemon is active.
	var retained []store.FirewallRule
	for _, er := range existing {
		if backendName == "iptables" && strings.Contains(er.SourceIP, ":") {
			retained = append(retained, er)
			continue
		}
		stillAlive := false
		if er.RuleType == "port" {
			for _, p := range fw.ExpandProtos(er.Proto) {
				if _, ok := liveSet[makeKey(er.RuleType, er.Action, p, er.PortRange, er.SourceIP)]; ok {
					stillAlive = true
					break
				}
			}
		} else {
			_, stillAlive = liveSet[makeKey(er.RuleType, er.Action, "ip", "", er.SourceIP)]
		}
		if stillAlive {
			retained = append(retained, er)
		} else {
			_ = m.store.DeleteFirewallRule(ctx, er.ID)
		}
	}
	existing = retained

	covered := make(map[string]struct{}, len(existing)*2)
	for _, er := range existing {
		if er.RuleType == "port" {
			for _, p := range fw.ExpandProtos(er.Proto) {
				covered[makeKey(er.RuleType, er.Action, p, er.PortRange, er.SourceIP)] = struct{}{}
			}
		} else {
			covered[makeKey(er.RuleType, er.Action, "ip", "", er.SourceIP)] = struct{}{}
		}
	}

	upperBackend := strings.ToUpper(backendName)
	for _, d := range discovered {
		sp := d.Spec
		if sp.RuleType == "port" {
			var missingProtos []string
			for _, p := range fw.ExpandProtos(sp.Proto) {
				if _, ok := covered[makeKey("port", sp.Action, p, sp.PortRange, sp.SourceIP)]; !ok {
					missingProtos = append(missingProtos, p)
				}
			}
			if len(missingProtos) == 0 {
				continue
			}
			finalProto := missingProtos[0]
			if len(missingProtos) >= 2 {
				finalProto = "tcp+udp"
			}

			remark := strings.TrimSpace(d.Remark)
			isGenericRemark := remark == "" || strings.HasPrefix(remark, "系统已有规则")
			if isGenericRemark && sp.Action == "allow" && sp.SourceIP == "" && fw.ProtoIncludesTCP(finalProto) {
				if m.cfg.Node.Role != "agent" && m.cfg.Server.Port > 0 && portRangeContains(sp.PortRange, m.cfg.Server.Port) {
					remark = fmt.Sprintf("ZeroPanel 面板端口 (%s 同步)", upperBackend)
				} else {
					for _, sshP := range sshPorts {
						if portRangeContains(sp.PortRange, sshP) {
							remark = fmt.Sprintf("SSH 远程连接端口 (%s 同步)", upperBackend)
							break
						}
					}
				}
			}
			if remark == "" {
				remark = fmt.Sprintf("系统已有规则 (%s)", upperBackend)
			}

			if _, err := m.store.CreateFirewallRule(ctx, &store.FirewallRule{
				RuleType:  "port",
				Action:    sp.Action,
				Proto:     finalProto,
				PortRange: sp.PortRange,
				SourceIP:  sp.SourceIP,
				Remark:    remark,
			}); err == nil {
				for _, p := range missingProtos {
					covered[makeKey("port", sp.Action, p, sp.PortRange, sp.SourceIP)] = struct{}{}
				}
			}
		} else if sp.RuleType == "ip" && sp.SourceIP != "" {
			k := makeKey("ip", sp.Action, "ip", "", sp.SourceIP)
			if _, ok := covered[k]; ok {
				continue
			}
			remark := strings.TrimSpace(d.Remark)
			if remark == "" {
				remark = fmt.Sprintf("系统已有规则 (%s)", upperBackend)
			}
			if _, err := m.store.CreateFirewallRule(ctx, &store.FirewallRule{
				RuleType: "ip",
				Action:   sp.Action,
				Proto:    "tcp",
				SourceIP: sp.SourceIP,
				Remark:   remark,
			}); err == nil {
				covered[k] = struct{}{}
			}
		}
	}
	return inputPolicy, nil
}

// detectSSHPorts inspects sshd_config (+ sshd_config.d) and live sshd listening sockets, falling back to 22.
func detectSSHPorts() []int {
	portMap := make(map[int]struct{})

	parseCfg := func(path string) {
		f, err := os.Open(path)
		if err != nil {
			return
		}
		defer f.Close()
		sc := bufio.NewScanner(f)
		for sc.Scan() {
			line := strings.TrimSpace(sc.Text())
			if line == "" || strings.HasPrefix(line, "#") {
				continue
			}
			fields := strings.Fields(line)
			if len(fields) >= 2 && strings.EqualFold(fields[0], "Port") {
				if p, err := strconv.Atoi(fields[1]); err == nil && p > 0 && p <= 65535 {
					portMap[p] = struct{}{}
				}
			}
		}
	}

	parseCfg("/etc/ssh/sshd_config")
	if matches, err := filepath.Glob("/etc/ssh/sshd_config.d/*.conf"); err == nil {
		for _, m := range matches {
			parseCfg(m)
		}
	}

	if conns, err := gopsnet.Connections("tcp"); err == nil {
		for _, c := range conns {
			if c.Status != "LISTEN" || c.Pid <= 0 || c.Laddr.Port == 0 {
				continue
			}
			if pr, err := process.NewProcess(c.Pid); err == nil {
				if name, err := pr.Name(); err == nil && strings.EqualFold(strings.TrimSpace(name), "sshd") {
					portMap[int(c.Laddr.Port)] = struct{}{}
				}
			}
		}
	}

	if len(portMap) == 0 {
		portMap[22] = struct{}{}
	}
	out := make([]int, 0, len(portMap))
	for p := range portMap {
		out = append(out, p)
	}
	sort.Ints(out)
	return out
}

func ipMatchesSource(clientIP, sourceSpec string) bool {
	if sourceSpec == "" {
		return true
	}
	ip := net.ParseIP(clientIP)
	if strings.Contains(sourceSpec, "/") {
		if _, cidr, err := net.ParseCIDR(sourceSpec); err == nil && ip != nil {
			return cidr.Contains(ip)
		}
	}
	return clientIP == sourceSpec
}

func (m *Module) actorIP(r *http.Request) (string, string) {
	if claims, ok := ipc.ClaimsFromContext(r.Context()); ok {
		return claims.Username, claims.ClientIP
	}
	return "admin", "127.0.0.1"
}

func (m *Module) audit(r *http.Request, action, target, result, detail string) {
	if m.store == nil {
		return
	}
	actor, ip := m.actorIP(r)
	_ = m.store.WriteAudit(r.Context(), actor, ip, action, target, result, detail)
}

func writeJSON(w http.ResponseWriter, status int, payload any) {
	w.Header().Set("Content-Type", "application/json; charset=utf-8")
	w.WriteHeader(status)
	_ = json.NewEncoder(w).Encode(payload)
}

func writeErr(w http.ResponseWriter, status int, code, message string, detail map[string]any) {
	if detail == nil {
		detail = map[string]any{}
	}
	writeJSON(w, status, map[string]any{
		"error": map[string]any{
			"code":    code,
			"message": message,
			"detail":  detail,
		},
	})
}
