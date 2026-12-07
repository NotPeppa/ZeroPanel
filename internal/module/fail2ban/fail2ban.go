package fail2ban

import (
	"bufio"
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"os"
	osexec "os/exec"
	"path/filepath"
	"regexp"
	"sort"
	"strconv"
	"strings"
	"time"

	gopsnet "github.com/shirou/gopsutil/v4/net"
	"github.com/shirou/gopsutil/v4/process"

	"github.com/NotPeppa/ZeroPanel/internal/config"
	"github.com/NotPeppa/ZeroPanel/internal/ipc"
	"github.com/NotPeppa/ZeroPanel/internal/store"
	"github.com/NotPeppa/ZeroPanel/internal/system"
	sysExec "github.com/NotPeppa/ZeroPanel/internal/system/exec"
	"github.com/NotPeppa/ZeroPanel/internal/system/repo"
	"github.com/NotPeppa/ZeroPanel/internal/task"
)

var (
	jailIdentRe = regexp.MustCompile(`^[a-zA-Z0-9_-]{2,48}$`)
	portListRe  = regexp.MustCompile(`^[0-9]{1,5}(?:,[0-9]{1,5})*$`)
)

const devInstallSettingKey = "dev_plugin_fail2ban"
const devBansSettingKey = "dev_fail2ban_bans"

type JailConfig struct {
	IgnoreIP            string `json:"ignore_ip"`
	BanTimeSec          int    `json:"bantime_sec"`  // e.g. 3600, -1 for permanent
	FindTimeSec         int    `json:"findtime_sec"` // e.g. 600
	MaxRetry            int    `json:"maxretry"`     // e.g. 5
	SSHDEnabled         bool   `json:"sshd_enabled"`
	SSHDPort            string `json:"sshd_port"` // e.g. "22" or "22,2222"
	NginxAuthEnabled    bool   `json:"nginx_auth_enabled"`
	NginxBotSearch      bool   `json:"nginx_botsearch_enabled"`
	WhitelistCurrentIP  bool   `json:"whitelist_current_ip,omitempty"`
}

type JailStatus struct {
	Name            string   `json:"name"`
	CurrentlyFailed int      `json:"currently_failed"`
	TotalFailed     int      `json:"total_failed"`
	CurrentlyBanned int      `json:"currently_banned"`
	TotalBanned     int      `json:"total_banned"`
	BannedIPs       []string `json:"banned_ips"`
}

type BannedIPEntry struct {
	Jail string `json:"jail"`
	IP   string `json:"ip"`
}

type Module struct {
	plat   system.Platform
	cfg    *config.Config
	store  *store.Store
	tasks  *task.Manager
	runner *sysExec.Runner
}

func New(plat system.Platform, cfg *config.Config, st *store.Store, tasks *task.Manager, runner *sysExec.Runner) *Module {
	if runner == nil {
		runner = sysExec.NewRunner(nil)
	}
	return &Module{
		plat:   plat,
		cfg:    cfg,
		store:  st,
		tasks:  tasks,
		runner: runner,
	}
}

func (m *Module) ID() string                                { return "fail2ban" }
func (m *Module) Name() string                              { return "Fail2ban 防暴力破解" }
func (m *Module) Available(p system.Platform) (bool, string) { return true, "" }
func (m *Module) Start(ctx context.Context) error           { return nil }
func (m *Module) Stop(ctx context.Context) error            { return nil }

func (m *Module) Register(mux *http.ServeMux) {
	mux.HandleFunc("GET /api/v1/nodes/{node}/fail2ban/status", m.handleStatus)
	mux.HandleFunc("POST /api/v1/nodes/{node}/fail2ban/install", m.handleInstall)
	mux.HandleFunc("DELETE /api/v1/nodes/{node}/fail2ban", m.handleUninstall)
	mux.HandleFunc("POST /api/v1/nodes/{node}/fail2ban/service/{action}", m.handleServiceAction)
	mux.HandleFunc("PUT /api/v1/nodes/{node}/fail2ban/config", m.handleUpdateConfig)
	mux.HandleFunc("POST /api/v1/nodes/{node}/fail2ban/ban", m.handleBanIP)
	mux.HandleFunc("POST /api/v1/nodes/{node}/fail2ban/unban", m.handleUnbanIP)
	mux.HandleFunc("GET /api/v1/nodes/{node}/fail2ban/logs", m.handleGetLogs)
}

// IsInstalled Fast check used by both Fail2ban status and Plugin Store summary.
func IsInstalled(ctx context.Context, plat system.Platform, st *store.Store) bool {
	if os.Geteuid() != 0 && st != nil {
		if v, err := st.GetSetting(ctx, devInstallSettingKey); err == nil {
			return v == "1"
		}
	}
	if _, ok := lookClientBin(); ok {
		return true
	}
	if os.Geteuid() == 0 && plat != nil {
		if ok, _, _ := plat.Pkg().IsInstalled("fail2ban"); ok {
			return true
		}
	}
	return false
}

func lookClientBin() (string, bool) {
	if p, err := osexec.LookPath("fail2ban-client"); err == nil && p != "" {
		return p, true
	}
	for _, dir := range []string{"/usr/bin", "/usr/local/bin", "/usr/sbin", "/sbin"} {
		cand := filepath.Join(dir, "fail2ban-client")
		if st, err := os.Stat(cand); err == nil && !st.IsDir() {
			return cand, true
		}
	}
	return "", false
}

func (m *Module) localJailConfigPath() string {
	if os.Geteuid() == 0 {
		return "/etc/fail2ban/jail.d/99-zeropanel.local"
	}
	return filepath.Join(m.cfg.Paths.DataDir, "fail2ban", "99-zeropanel.local")
}

func defaultJailConfig() JailConfig {
	ports := detectSSHPorts()
	portStrs := make([]string, 0, len(ports))
	for _, p := range ports {
		portStrs = append(portStrs, strconv.Itoa(p))
	}
	return JailConfig{
		IgnoreIP:         "127.0.0.1/8 ::1",
		BanTimeSec:       3600,
		FindTimeSec:      600,
		MaxRetry:         5,
		SSHDEnabled:      true,
		SSHDPort:         strings.Join(portStrs, ","),
		NginxAuthEnabled: false,
		NginxBotSearch:   false,
	}
}

func (m *Module) loadSavedJailConfig(ctx context.Context) JailConfig {
	cfg := defaultJailConfig()
	if m.store != nil {
		if raw, err := m.store.GetSetting(ctx, "fail2ban_jail_config"); err == nil && raw != "" {
			_ = json.Unmarshal([]byte(raw), &cfg)
		}
	}
	if strings.TrimSpace(cfg.IgnoreIP) == "" {
		cfg.IgnoreIP = "127.0.0.1/8 ::1"
	}
	if cfg.FindTimeSec < 30 {
		cfg.FindTimeSec = 600
	}
	if cfg.MaxRetry < 1 {
		cfg.MaxRetry = 5
	}
	if cfg.BanTimeSec == 0 {
		cfg.BanTimeSec = 3600
	}
	if strings.TrimSpace(cfg.SSHDPort) == "" {
		cfg.SSHDPort = "22"
	}
	return cfg
}

func (m *Module) resolveBanAction() string {
	switch m.plat.Firewall().Name() {
	case "ufw":
		return "ufw"
	case "firewalld":
		return "firewallcmd-rich-rules"
	case "nftables":
		return "nftables-multiport"
	default:
		return "iptables-multiport"
	}
}

func (m *Module) renderJailLocal(jc JailConfig) string {
	info := m.plat.Info()
	banAction := m.resolveBanAction()

	var b bytes.Buffer
	b.WriteString("# Managed by ZeroPanel - Do not edit manually\n")
	b.WriteString("[DEFAULT]\n")
	fmt.Fprintf(&b, "ignoreip = %s\n", jc.IgnoreIP)
	fmt.Fprintf(&b, "bantime = %d\n", jc.BanTimeSec)
	fmt.Fprintf(&b, "findtime = %d\n", jc.FindTimeSec)
	fmt.Fprintf(&b, "maxretry = %d\n", jc.MaxRetry)
	fmt.Fprintf(&b, "banaction = %s\n", banAction)
	if info.InitSystem == "systemd" {
		b.WriteString("backend = systemd\n")
	}
	b.WriteString("\n")

	b.WriteString("[sshd]\n")
	fmt.Fprintf(&b, "enabled = %v\n", jc.SSHDEnabled)
	fmt.Fprintf(&b, "port = %s\n", jc.SSHDPort)
	if info.InitSystem != "systemd" {
		logPath := "/var/log/auth.log"
		if info.Family == "alpine" || info.Family == "rhel" {
			if _, err := os.Stat("/var/log/secure"); err == nil {
				logPath = "/var/log/secure"
			} else {
				logPath = "/var/log/messages"
			}
		}
		fmt.Fprintf(&b, "logpath = %s\n", logPath)
	}
	b.WriteString("\n")

	if jc.NginxAuthEnabled {
		if _, err := os.Stat("/var/log/nginx/error.log"); err == nil || os.Geteuid() != 0 {
			b.WriteString("[nginx-http-auth]\n")
			b.WriteString("enabled = true\n")
			b.WriteString("port = http,https\n")
			b.WriteString("logpath = /var/log/nginx/error.log\n\n")
		}
	}
	if jc.NginxBotSearch {
		if _, err := os.Stat("/var/log/nginx/access.log"); err == nil || os.Geteuid() != 0 {
			b.WriteString("[nginx-botsearch]\n")
			b.WriteString("enabled = true\n")
			b.WriteString("port = http,https\n")
			b.WriteString("logpath = /var/log/nginx/access.log\n\n")
		}
	}
	return b.String()
}

func (m *Module) writeJailConfig(ctx context.Context, jc JailConfig) error {
	p := m.localJailConfigPath()
	if err := os.MkdirAll(filepath.Dir(p), 0o755); err != nil {
		return err
	}
	content := m.renderJailLocal(jc)
	tmp := p + ".tmp"
	if err := os.WriteFile(tmp, []byte(content), 0o644); err != nil {
		return err
	}
	if err := os.Rename(tmp, p); err != nil {
		_ = os.Remove(tmp)
		return err
	}
	if m.store != nil {
		if raw, err := json.Marshal(jc); err == nil {
			_ = m.store.SetSetting(ctx, "fail2ban_jail_config", string(raw))
		}
	}
	return nil
}

func (m *Module) handleStatus(w http.ResponseWriter, r *http.Request) {
	ctx := r.Context()
	installed := IsInstalled(ctx, m.plat, m.store)
	versionStr := ""
	running := false
	var jails []JailStatus
	var bannedEntries []BannedIPEntry

	jc := m.loadSavedJailConfig(ctx)

	if installed {
		if os.Geteuid() == 0 {
			if bin, ok := lookClientBin(); ok {
				if res, err := m.runner.Run(ctx, 4*time.Second, bin, "--version"); err == nil {
					firstLine := strings.TrimSpace(strings.Split(res.Stdout, "\n")[0])
					versionStr = strings.TrimPrefix(firstLine, "Fail2Ban ")
				}
				if res, err := m.runner.Run(ctx, 4*time.Second, bin, "ping"); err == nil && strings.Contains(strings.ToLower(res.Stdout), "pong") {
					running = true
				}
				if !running {
					if st, err := m.plat.Service().Status("fail2ban"); err == nil {
						running = st.Running
					}
				}
				if running {
					jails, bannedEntries = m.inspectLiveJails(ctx, bin)
				}
			}
		} else {
			// Non-root --dev mode simulation
			running = true
			versionStr = "v1.1.0 (dev)"
			devBans := m.loadDevBans(ctx)
			if jc.SSHDEnabled {
				ips := devBans["sshd"]
				if ips == nil {
					ips = []string{}
				}
				jails = append(jails, JailStatus{
					Name:            "sshd",
					CurrentlyBanned: len(ips),
					TotalBanned:     len(ips),
					BannedIPs:       ips,
				})
				for _, ip := range ips {
					bannedEntries = append(bannedEntries, BannedIPEntry{Jail: "sshd", IP: ip})
				}
			}
			if jc.NginxAuthEnabled {
				ips := devBans["nginx-http-auth"]
				if ips == nil {
					ips = []string{}
				}
				jails = append(jails, JailStatus{
					Name:            "nginx-http-auth",
					CurrentlyBanned: len(ips),
					TotalBanned:     len(ips),
					BannedIPs:       ips,
				})
				for _, ip := range ips {
					bannedEntries = append(bannedEntries, BannedIPEntry{Jail: "nginx-http-auth", IP: ip})
				}
			}
		}
	}

	if jails == nil {
		jails = []JailStatus{}
	}
	if bannedEntries == nil {
		bannedEntries = []BannedIPEntry{}
	}

	writeJSON(w, http.StatusOK, map[string]any{
		"installed":   installed,
		"running":     running,
		"version":     versionStr,
		"ban_action":  m.resolveBanAction(),
		"config_path": m.localJailConfigPath(),
		"config":      jc,
		"jails":       jails,
		"banned_ips":  bannedEntries,
	})
}

func (m *Module) inspectLiveJails(ctx context.Context, bin string) ([]JailStatus, []BannedIPEntry) {
	res, err := m.runner.Run(ctx, 5*time.Second, bin, "status")
	if err != nil {
		return nil, nil
	}
	var jailNames []string
	for _, line := range strings.Split(res.Stdout, "\n") {
		if idx := strings.Index(line, "Jail list:"); idx >= 0 {
			rawList := strings.TrimSpace(line[idx+len("Jail list:"):])
			for _, part := range strings.Split(rawList, ",") {
				name := strings.TrimSpace(part)
				if name != "" && jailIdentRe.MatchString(name) {
					jailNames = append(jailNames, name)
				}
			}
		}
	}

	var jails []JailStatus
	var allBanned []BannedIPEntry
	for _, jn := range jailNames {
		jRes, err := m.runner.Run(ctx, 5*time.Second, bin, "status", jn)
		if err != nil {
			continue
		}
		js := parseJailDetailOutput(jn, jRes.Stdout)
		jails = append(jails, js)
		for _, ip := range js.BannedIPs {
			allBanned = append(allBanned, BannedIPEntry{Jail: jn, IP: ip})
		}
	}
	return jails, allBanned
}

// parseJailDetailOutput parses `fail2ban-client status <jail>` text output cleanly.
func parseJailDetailOutput(name, out string) JailStatus {
	js := JailStatus{Name: name, BannedIPs: []string{}}
	parseIntAfter := func(line, label string) (int, bool) {
		idx := strings.Index(line, label)
		if idx < 0 {
			return 0, false
		}
		v, err := strconv.Atoi(strings.TrimSpace(line[idx+len(label):]))
		return v, err == nil
	}
	for _, line := range strings.Split(out, "\n") {
		if v, ok := parseIntAfter(line, "Currently failed:"); ok {
			js.CurrentlyFailed = v
		} else if v, ok := parseIntAfter(line, "Total failed:"); ok {
			js.TotalFailed = v
		} else if v, ok := parseIntAfter(line, "Currently banned:"); ok {
			js.CurrentlyBanned = v
		} else if v, ok := parseIntAfter(line, "Total banned:"); ok {
			js.TotalBanned = v
		} else if idx := strings.Index(line, "Banned IP list:"); idx >= 0 {
			rawIPs := strings.Fields(strings.TrimSpace(line[idx+len("Banned IP list:"):]))
			for _, tok := range rawIPs {
				if net.ParseIP(tok) != nil {
					js.BannedIPs = append(js.BannedIPs, tok)
				}
			}
		}
	}
	return js
}

func (m *Module) handleInstall(w http.ResponseWriter, r *http.Request) {
	ctx := r.Context()
	var req struct {
		AcceptRepos []string `json:"accept_repos"`
	}
	_ = json.NewDecoder(http.MaxBytesReader(w, r.Body, 4096)).Decode(&req)

	actor, ip := m.actorIP(r)
	info := m.plat.Info()

	// On RHEL/Rocky/Alma, fail2ban lives in EPEL (L3 community repo -> check consent §8.1.1)
	if info.Family == "rhel" {
		if _, err := repo.VerifyRepoAllowed(ctx, m.store, actor, ip, "epel", req.AcceptRepos); err != nil {
			var consentErr *repo.ConsentRequiredError
			if errors.As(err, &consentErr) {
				writeErr(w, http.StatusConflict, "REPO_CONSENT_REQUIRED", consentErr.Error(), map[string]any{
					"repo": consentErr.Repo,
				})
				return
			}
			writeErr(w, http.StatusForbidden, "REPO_POLICY_BLOCKED", err.Error(), nil)
			return
		}
	}

	tRec, err := m.tasks.Submit(ctx, "fail2ban.install", "pkg", actor, func(bgCtx context.Context, logOut io.Writer, setProgress func(int)) error {
		setProgress(15)
		isRoot := os.Geteuid() == 0

		if isRoot {
			switch info.Family {
			case "rhel":
				if ok, _, _ := m.plat.Pkg().IsInstalled("epel-release"); !ok {
					fmt.Fprintln(logOut, "==> 正在启用 EPEL 软件源 (epel-release)...")
					if err := m.plat.Pkg().Install(bgCtx, []string{"epel-release"}, logOut); err != nil {
						return fmt.Errorf("安装 epel-release 失败: %w", err)
					}
				}
				setProgress(40)
				fmt.Fprintln(logOut, "==> 正在安装 fail2ban...")
				if err := m.plat.Pkg().Install(bgCtx, []string{"fail2ban"}, logOut); err != nil {
					return fmt.Errorf("安装 fail2ban 失败: %w", err)
				}
			case "debian":
				fmt.Fprintln(logOut, "==> 正在安装 fail2ban 与 systemd 日志后端适配器...")
				if err := m.plat.Pkg().Install(bgCtx, []string{"fail2ban", "python3-systemd"}, logOut); err != nil {
					fmt.Fprintln(logOut, "==> 回退仅安装 fail2ban 主包...")
					if err2 := m.plat.Pkg().Install(bgCtx, []string{"fail2ban"}, logOut); err2 != nil {
						return fmt.Errorf("安装 fail2ban 失败: %w", err2)
					}
				}
			default:
				fmt.Fprintln(logOut, "==> 正在安装 fail2ban...")
				if err := m.plat.Pkg().Install(bgCtx, []string{"fail2ban"}, logOut); err != nil {
					return fmt.Errorf("安装 fail2ban 失败: %w", err)
				}
				if info.Family == "alpine" {
					// Ensure /var/log/messages exists on minimal Alpine OpenRC images so sshd jail starts cleanly
					if _, statErr := os.Stat("/var/log/messages"); os.IsNotExist(statErr) {
						_ = os.MkdirAll("/var/log", 0o755)
						_ = os.WriteFile("/var/log/messages", []byte{}, 0o640)
					}
				}
			}
		} else {
			fmt.Fprintln(logOut, "[dev-mode] 模拟安装 Fail2ban 防暴力破解服务...")
			if m.store != nil {
				_ = m.store.SetSetting(bgCtx, devInstallSettingKey, "1")
			}
		}

		setProgress(75)
		jc := m.loadSavedJailConfig(bgCtx)
		if ip != "" && ip != "127.0.0.1" && !strings.Contains(jc.IgnoreIP, ip) {
			jc.IgnoreIP = strings.TrimSpace(jc.IgnoreIP + " " + ip)
		}
		if err := m.writeJailConfig(bgCtx, jc); err != nil {
			return fmt.Errorf("写入 jail.local 配置失败: %w", err)
		}
		fmt.Fprintf(logOut, "==> 已生成防爆破策略 (%s, SSH 端口=%s, 联动防火墙动作=%s)\n", m.localJailConfigPath(), jc.SSHDPort, m.resolveBanAction())

		if isRoot {
			_ = m.plat.Service().Enable("fail2ban")
			if err := m.plat.Service().Restart("fail2ban"); err != nil {
				if sErr := m.plat.Service().Start("fail2ban"); sErr != nil {
					return fmt.Errorf("启动 fail2ban 服务失败: %w", err)
				}
			}
		}
		setProgress(100)
		_ = m.store.WriteAudit(bgCtx, actor, ip, "fail2ban.install", "fail2ban", "success", "")
		fmt.Fprintln(logOut, "==> Fail2ban 防暴力破解服务已启动并生效！")
		return nil
	})
	if err != nil {
		writeErr(w, http.StatusInternalServerError, "TASK_SUBMIT_FAILED", err.Error(), nil)
		return
	}
	writeJSON(w, http.StatusAccepted, map[string]any{"task_id": tRec.ID})
}

func (m *Module) handleUninstall(w http.ResponseWriter, r *http.Request) {
	actor, ip := m.actorIP(r)
	tRec, err := m.tasks.Submit(r.Context(), "fail2ban.uninstall", "pkg", actor, func(bgCtx context.Context, logOut io.Writer, setProgress func(int)) error {
		setProgress(20)
		if os.Geteuid() == 0 {
			fmt.Fprintln(logOut, "==> 正在停止并禁用 fail2ban 服务...")
			_ = m.plat.Service().Stop("fail2ban")
			_ = m.plat.Service().Disable("fail2ban")
			setProgress(50)
			_ = os.Remove(m.localJailConfigPath())
			fmt.Fprintln(logOut, "==> 正在移除 fail2ban 软件包...")
			if err := m.plat.Pkg().Remove(bgCtx, []string{"fail2ban"}, logOut); err != nil {
				return fmt.Errorf("卸载 fail2ban 失败: %w", err)
			}
		} else {
			fmt.Fprintln(logOut, "[dev-mode] 模拟卸载 Fail2ban 服务...")
			_ = os.Remove(m.localJailConfigPath())
			if m.store != nil {
				_ = m.store.SetSetting(bgCtx, devInstallSettingKey, "0")
				_ = m.store.DeleteSetting(bgCtx, devBansSettingKey)
			}
		}
		setProgress(100)
		_ = m.store.WriteAudit(bgCtx, actor, ip, "fail2ban.uninstall", "fail2ban", "success", "")
		fmt.Fprintln(logOut, "==> Fail2ban 已卸载。")
		return nil
	})
	if err != nil {
		writeErr(w, http.StatusInternalServerError, "TASK_SUBMIT_FAILED", err.Error(), nil)
		return
	}
	writeJSON(w, http.StatusAccepted, map[string]any{"task_id": tRec.ID})
}

func (m *Module) handleServiceAction(w http.ResponseWriter, r *http.Request) {
	action := strings.ToLower(strings.TrimSpace(r.PathValue("action")))
	switch action {
	case "start", "stop", "restart", "reload":
	default:
		writeErr(w, http.StatusBadRequest, "INVALID_ACTION", "不支持的服务动作", nil)
		return
	}
	if os.Geteuid() == 0 {
		var err error
		switch action {
		case "start":
			err = m.plat.Service().Start("fail2ban")
		case "stop":
			err = m.plat.Service().Stop("fail2ban")
		case "restart":
			err = m.plat.Service().Restart("fail2ban")
		case "reload":
			if bin, ok := lookClientBin(); ok {
				_, err = m.runner.Run(r.Context(), 10*time.Second, bin, "reload")
			} else {
				err = m.plat.Service().Reload("fail2ban")
			}
		}
		if err != nil {
			writeErr(w, http.StatusInternalServerError, "SERVICE_ACTION_FAILED", err.Error(), nil)
			return
		}
	}
	actor, ip := m.actorIP(r)
	_ = m.store.WriteAudit(r.Context(), actor, ip, "fail2ban.service."+action, "fail2ban", "success", "")
	writeJSON(w, http.StatusOK, map[string]any{"ok": true, "action": action})
}

func (m *Module) handleUpdateConfig(w http.ResponseWriter, r *http.Request) {
	var jc JailConfig
	if err := json.NewDecoder(http.MaxBytesReader(w, r.Body, 16384)).Decode(&jc); err != nil {
		writeErr(w, http.StatusBadRequest, "INVALID_JSON", "请求格式无效", nil)
		return
	}

	if jc.BanTimeSec != -1 && (jc.BanTimeSec < 60 || jc.BanTimeSec > 31536000) {
		writeErr(w, http.StatusBadRequest, "INVALID_BANTIME", "封禁时长须为 -1（永久封禁）或 60–31536000 秒之间", nil)
		return
	}
	if jc.FindTimeSec < 30 || jc.FindTimeSec > 86400 {
		writeErr(w, http.StatusBadRequest, "INVALID_FINDTIME", "检测时间窗须在 30–86400 秒之间", nil)
		return
	}
	if jc.MaxRetry < 1 || jc.MaxRetry > 100 {
		writeErr(w, http.StatusBadRequest, "INVALID_MAXRETRY", "最大重试次数须在 1–100 之间", nil)
		return
	}

	jc.SSHDPort = strings.ReplaceAll(strings.TrimSpace(jc.SSHDPort), " ", "")
	if jc.SSHDPort == "" {
		jc.SSHDPort = "22"
	}
	if !portListRe.MatchString(jc.SSHDPort) {
		writeErr(w, http.StatusBadRequest, "INVALID_SSHD_PORT", "SSH 端口格式无效（示例: 22 或 22,2222）", nil)
		return
	}
	for _, pStr := range strings.Split(jc.SSHDPort, ",") {
		pNum, _ := strconv.Atoi(pStr)
		if pNum < 1 || pNum > 65535 {
			writeErr(w, http.StatusBadRequest, "INVALID_SSHD_PORT", fmt.Sprintf("端口号 %d 超出 1–65535 范围", pNum), nil)
			return
		}
	}

	// Validate each token in ignore_ip (must be valid IP or CIDR)
	var cleanIgnore []string
	for _, tok := range strings.Fields(strings.ReplaceAll(jc.IgnoreIP, ",", " ")) {
		if strings.Contains(tok, "/") {
			if _, _, err := net.ParseCIDR(tok); err != nil {
				writeErr(w, http.StatusBadRequest, "INVALID_IGNORE_IP", fmt.Sprintf("无效白名单网段 %q", tok), nil)
				return
			}
		} else if net.ParseIP(tok) == nil {
			writeErr(w, http.StatusBadRequest, "INVALID_IGNORE_IP", fmt.Sprintf("无效白名单 IP %q", tok), nil)
			return
		}
		cleanIgnore = append(cleanIgnore, tok)
	}
	actor, clientIP := m.actorIP(r)
	if jc.WhitelistCurrentIP && clientIP != "" && net.ParseIP(clientIP) != nil {
		found := false
		for _, item := range cleanIgnore {
			if item == clientIP {
				found = true
				break
			}
		}
		if !found {
			cleanIgnore = append(cleanIgnore, clientIP)
		}
	}
	if len(cleanIgnore) == 0 {
		cleanIgnore = []string{"127.0.0.1/8", "::1"}
	}
	jc.IgnoreIP = strings.Join(cleanIgnore, " ")
	jc.WhitelistCurrentIP = false

	if err := m.writeJailConfig(r.Context(), jc); err != nil {
		writeErr(w, http.StatusInternalServerError, "WRITE_CONFIG_FAILED", err.Error(), nil)
		return
	}

	if os.Geteuid() == 0 {
		if bin, ok := lookClientBin(); ok {
			if _, err := m.runner.Run(r.Context(), 12*time.Second, bin, "reload"); err != nil {
				_ = m.plat.Service().Restart("fail2ban")
			}
		}
	}

	_ = m.store.WriteAudit(r.Context(), actor, clientIP, "fail2ban.update_config", "jail.local", "success",
		fmt.Sprintf("sshd=%v maxretry=%d bantime=%ds", jc.SSHDEnabled, jc.MaxRetry, jc.BanTimeSec))
	writeJSON(w, http.StatusOK, map[string]any{"config": jc})
}

func (m *Module) handleBanIP(w http.ResponseWriter, r *http.Request) {
	var req struct {
		Jail string `json:"jail"`
		IP   string `json:"ip"`
	}
	if err := json.NewDecoder(http.MaxBytesReader(w, r.Body, 4096)).Decode(&req); err != nil {
		writeErr(w, http.StatusBadRequest, "INVALID_JSON", "请求格式无效", nil)
		return
	}
	jail := strings.TrimSpace(req.Jail)
	if jail == "" {
		jail = "sshd"
	}
	ipStr := strings.TrimSpace(req.IP)
	if !jailIdentRe.MatchString(jail) {
		writeErr(w, http.StatusBadRequest, "INVALID_JAIL", "无效的监狱名称", nil)
		return
	}
	parsedIP := net.ParseIP(ipStr)
	if parsedIP == nil {
		writeErr(w, http.StatusBadRequest, "INVALID_IP", "请输入有效的 IPv4 或 IPv6 地址", nil)
		return
	}
	actor, clientIP := m.actorIP(r)
	if parsedIP.IsLoopback() || ipStr == clientIP {
		writeErr(w, http.StatusBadRequest, "SELF_LOCKOUT_PREVENTED",
			fmt.Sprintf("禁止封禁回环地址或当前登录客户端 IP (%s)", clientIP), nil)
		return
	}

	if os.Geteuid() == 0 {
		bin, ok := lookClientBin()
		if !ok {
			writeErr(w, http.StatusBadRequest, "NOT_INSTALLED", "Fail2ban 尚未安装", nil)
			return
		}
		if res, err := m.runner.Run(r.Context(), 8*time.Second, bin, "set", jail, "banip", ipStr); err != nil {
			writeErr(w, http.StatusInternalServerError, "BAN_FAILED", strings.TrimSpace(res.Stderr+" "+err.Error()), nil)
			return
		}
	} else {
		devBans := m.loadDevBans(r.Context())
		found := false
		for _, existing := range devBans[jail] {
			if existing == ipStr {
				found = true
				break
			}
		}
		if !found {
			devBans[jail] = append(devBans[jail], ipStr)
			m.saveDevBans(r.Context(), devBans)
		}
	}

	_ = m.store.WriteAudit(r.Context(), actor, clientIP, "fail2ban.ban_ip", ipStr, "success", "jail="+jail)
	writeJSON(w, http.StatusOK, map[string]any{"banned": true, "jail": jail, "ip": ipStr})
}

func (m *Module) handleUnbanIP(w http.ResponseWriter, r *http.Request) {
	var req struct {
		Jail string `json:"jail"`
		IP   string `json:"ip"`
	}
	if err := json.NewDecoder(http.MaxBytesReader(w, r.Body, 4096)).Decode(&req); err != nil {
		writeErr(w, http.StatusBadRequest, "INVALID_JSON", "请求格式无效", nil)
		return
	}
	jail := strings.TrimSpace(req.Jail)
	ipStr := strings.TrimSpace(req.IP)
	if !jailIdentRe.MatchString(jail) || net.ParseIP(ipStr) == nil {
		writeErr(w, http.StatusBadRequest, "INVALID_PARAMS", "无效的监狱名或 IP 地址", nil)
		return
	}

	if os.Geteuid() == 0 {
		bin, ok := lookClientBin()
		if !ok {
			writeErr(w, http.StatusBadRequest, "NOT_INSTALLED", "Fail2ban 尚未安装", nil)
			return
		}
		if res, err := m.runner.Run(r.Context(), 8*time.Second, bin, "set", jail, "unbanip", ipStr); err != nil {
			writeErr(w, http.StatusInternalServerError, "UNBAN_FAILED", strings.TrimSpace(res.Stderr+" "+err.Error()), nil)
			return
		}
	} else {
		devBans := m.loadDevBans(r.Context())
		var next []string
		for _, existing := range devBans[jail] {
			if existing != ipStr {
				next = append(next, existing)
			}
		}
		devBans[jail] = next
		m.saveDevBans(r.Context(), devBans)
	}

	actor, clientIP := m.actorIP(r)
	_ = m.store.WriteAudit(r.Context(), actor, clientIP, "fail2ban.unban_ip", ipStr, "success", "jail="+jail)
	writeJSON(w, http.StatusOK, map[string]any{"unbanned": true, "jail": jail, "ip": ipStr})
}

func (m *Module) handleGetLogs(w http.ResponseWriter, r *http.Request) {
	var logs string
	if raw, err := os.ReadFile("/var/log/fail2ban.log"); err == nil && len(raw) > 0 {
		lines := strings.Split(strings.TrimRight(string(raw), "\n"), "\n")
		if len(lines) > 150 {
			lines = lines[len(lines)-150:]
		}
		logs = strings.Join(lines, "\n")
	} else if os.Geteuid() == 0 {
		logs, _ = m.plat.Service().Logs("fail2ban", 150)
	} else {
		logs = "[dev-mode] Fail2ban simulation active. Policy file: " + m.localJailConfigPath()
	}
	writeJSON(w, http.StatusOK, map[string]any{"logs": logs})
}

func (m *Module) loadDevBans(ctx context.Context) map[string][]string {
	out := map[string][]string{}
	if m.store == nil {
		return out
	}
	if raw, err := m.store.GetSetting(ctx, devBansSettingKey); err == nil && raw != "" {
		_ = json.Unmarshal([]byte(raw), &out)
	}
	return out
}

func (m *Module) saveDevBans(ctx context.Context, bans map[string][]string) {
	if m.store == nil {
		return
	}
	if raw, err := json.Marshal(bans); err == nil {
		_ = m.store.SetSetting(ctx, devBansSettingKey, string(raw))
	}
}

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

func (m *Module) actorIP(r *http.Request) (string, string) {
	if claims, ok := ipc.ClaimsFromContext(r.Context()); ok {
		return claims.Username, claims.ClientIP
	}
	return "admin", "127.0.0.1"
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
