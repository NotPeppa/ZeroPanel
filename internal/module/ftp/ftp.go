package ftp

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
	"strconv"
	"strings"
	"syscall"
	"time"

	"github.com/NotPeppa/ZeroPanel/internal/config"
	"github.com/NotPeppa/ZeroPanel/internal/ipc"
	"github.com/NotPeppa/ZeroPanel/internal/security"
	"github.com/NotPeppa/ZeroPanel/internal/store"
	"github.com/NotPeppa/ZeroPanel/internal/system"
	sysExec "github.com/NotPeppa/ZeroPanel/internal/system/exec"
	"github.com/NotPeppa/ZeroPanel/internal/task"
)

const (
	ftpSecretPurpose     = "ftp-user-password"
	devInstallSettingKey = "dev_plugin_ftp"
	ftpConfigSettingKey  = "ftp_server_config"
	gecosManagedMarker   = "ZeroPanel FTP"
)

var ftpUsernameRe = regexp.MustCompile(`^[a-z][a-z0-9_-]{2,28}$`)

var forbiddenFTPUsers = map[string]bool{
	"root": true, "daemon": true, "bin": true, "sys": true, "sync": true,
	"nobody": true, "nogroup": true, "www-data": true, "nginx": true,
	"caddy": true, "apache": true, "httpd": true, "zeropanel": true,
	"sshd": true, "ftp": true, "anonymous": true, "mysql": true,
	"mariadb": true, "postgres": true, "redis": true, "memcached": true,
	"ubuntu": true, "debian": true, "centos": true, "rocky": true, "alpine": true, "admin": true,
}

type ServerConfig struct {
	Port        int    `json:"port"`          // default 21
	PasvMinPort int    `json:"pasv_min_port"` // default 39000
	PasvMaxPort int    `json:"pasv_max_port"` // default 40000
	PasvAddress string `json:"pasv_address"`  // optional public IP for cloud NAT
	TLSEnabled  bool   `json:"tls_enabled"`   // Explicit FTPS (AUTH TLS)
	RequireTLS  bool   `json:"require_tls"`   // Reject cleartext FTP login when TLSEnabled
}

type Module struct {
	plat    system.Platform
	cfg     *config.Config
	store   *store.Store
	sealBox *security.SealBox
	tasks   *task.Manager
	runner  *sysExec.Runner
}

func New(plat system.Platform, cfg *config.Config, st *store.Store, sealBox *security.SealBox, tasks *task.Manager, runner *sysExec.Runner) *Module {
	if runner == nil {
		runner = sysExec.NewRunner(nil)
	}
	return &Module{
		plat:    plat,
		cfg:     cfg,
		store:   st,
		sealBox: sealBox,
		tasks:   tasks,
		runner:  runner,
	}
}

func (m *Module) ID() string                                { return "ftp" }
func (m *Module) Name() string                              { return "FTP 文件传输服务 (vsftpd)" }
func (m *Module) Available(p system.Platform) (bool, string) { return true, "" }
func (m *Module) Start(ctx context.Context) error           { return nil }
func (m *Module) Stop(ctx context.Context) error            { return nil }

func (m *Module) Register(mux *http.ServeMux) {
	mux.HandleFunc("GET /api/v1/nodes/{node}/ftp/status", m.handleStatus)
	mux.HandleFunc("POST /api/v1/nodes/{node}/ftp/install", m.handleInstall)
	mux.HandleFunc("DELETE /api/v1/nodes/{node}/ftp", m.handleUninstall)
	mux.HandleFunc("POST /api/v1/nodes/{node}/ftp/service/{action}", m.handleServiceAction)
	mux.HandleFunc("PUT /api/v1/nodes/{node}/ftp/config", m.handleUpdateConfig)
	mux.HandleFunc("GET /api/v1/nodes/{node}/ftp/logs", m.handleGetLogs)

	mux.HandleFunc("GET /api/v1/nodes/{node}/ftp/users", m.handleListUsers)
	mux.HandleFunc("POST /api/v1/nodes/{node}/ftp/users", m.handleCreateUser)
	mux.HandleFunc("PUT /api/v1/nodes/{node}/ftp/users/{id}", m.handleUpdateUser)
	mux.HandleFunc("POST /api/v1/nodes/{node}/ftp/users/{id}/reveal", m.handleRevealPassword)
	mux.HandleFunc("DELETE /api/v1/nodes/{node}/ftp/users/{id}", m.handleDeleteUser)
}

// IsInstalled Fast probe used by both FTP module and Plugin Store sidebar summary.
func IsInstalled(ctx context.Context, plat system.Platform, st *store.Store) bool {
	if os.Geteuid() != 0 && st != nil {
		if v, err := st.GetSetting(ctx, devInstallSettingKey); err == nil {
			return v == "1"
		}
	}
	if _, ok := lookVsftpdBin(); ok {
		return true
	}
	if os.Geteuid() == 0 && plat != nil {
		if ok, _, _ := plat.Pkg().IsInstalled("vsftpd"); ok {
			return true
		}
	}
	return false
}

func lookVsftpdBin() (string, bool) {
	if p, err := osexec.LookPath("vsftpd"); err == nil && p != "" {
		return p, true
	}
	for _, dir := range []string{"/usr/sbin", "/sbin", "/usr/bin", "/usr/local/sbin"} {
		cand := filepath.Join(dir, "vsftpd")
		if st, err := os.Stat(cand); err == nil && !st.IsDir() {
			return cand, true
		}
	}
	return "", false
}

func (m *Module) mainConfPath() string {
	if os.Geteuid() != 0 {
		return filepath.Join(m.cfg.Paths.DataDir, "ftp", "vsftpd.conf")
	}
	switch m.plat.Info().Family {
	case "rhel", "alpine":
		return "/etc/vsftpd/vsftpd.conf"
	default:
		if _, err := os.Stat("/etc/vsftpd.conf"); err == nil {
			return "/etc/vsftpd.conf"
		}
		if _, err := os.Stat("/etc/vsftpd/vsftpd.conf"); err == nil {
			return "/etc/vsftpd/vsftpd.conf"
		}
		return "/etc/vsftpd.conf"
	}
}

func (m *Module) baseEtcDir() string {
	if os.Geteuid() != 0 {
		return filepath.Join(m.cfg.Paths.DataDir, "ftp")
	}
	return "/etc/vsftpd"
}

func (m *Module) userConfigDir() string {
	return filepath.Join(m.baseEtcDir(), "users.d")
}

func (m *Module) userListPath() string {
	return filepath.Join(m.baseEtcDir(), "user_list")
}

func defaultServerConfig() ServerConfig {
	return ServerConfig{
		Port:        21,
		PasvMinPort: 39000,
		PasvMaxPort: 40000,
		PasvAddress: "",
		TLSEnabled:  true,
		RequireTLS:  false,
	}
}

func (m *Module) loadServerConfig(ctx context.Context) ServerConfig {
	sc := defaultServerConfig()
	if m.store != nil {
		if raw, err := m.store.GetSetting(ctx, ftpConfigSettingKey); err == nil && raw != "" {
			_ = json.Unmarshal([]byte(raw), &sc)
		}
	}
	if sc.Port < 1 || sc.Port > 65535 {
		sc.Port = 21
	}
	if sc.PasvMinPort < 1024 || sc.PasvMinPort > 65535 {
		sc.PasvMinPort = 39000
	}
	if sc.PasvMaxPort < sc.PasvMinPort || sc.PasvMaxPort > 65535 {
		sc.PasvMaxPort = 40000
	}
	return sc
}

func (m *Module) renderMainConfig(sc ServerConfig) string {
	var b bytes.Buffer
	b.WriteString("# Managed by ZeroPanel - vsftpd configuration\n")
	b.WriteString("listen=YES\n")
	b.WriteString("listen_ipv6=NO\n")
	fmt.Fprintf(&b, "listen_port=%d\n", sc.Port)
	b.WriteString("anonymous_enable=NO\n")
	b.WriteString("local_enable=YES\n")
	b.WriteString("write_enable=YES\n")
	b.WriteString("local_umask=022\n")
	b.WriteString("dirmessage_enable=YES\n")
	b.WriteString("use_localtime=YES\n")
	b.WriteString("xferlog_enable=YES\n")
	b.WriteString("connect_from_port_20=YES\n")
	b.WriteString("chroot_local_user=YES\n")
	b.WriteString("allow_writeable_chroot=YES\n")
	b.WriteString("seccomp_sandbox=NO\n")
	b.WriteString("secure_chroot_dir=/var/run/vsftpd/empty\n")
	if m.plat.Info().Family != "alpine" {
		b.WriteString("pam_service_name=vsftpd\n")
	}

	// Strict whitelist: only ZeroPanel-managed enabled FTP accounts may log in
	b.WriteString("userlist_enable=YES\n")
	b.WriteString("userlist_deny=NO\n")
	fmt.Fprintf(&b, "userlist_file=%s\n", m.userListPath())
	fmt.Fprintf(&b, "user_config_dir=%s\n", m.userConfigDir())

	// Passive mode range for firewall & NAT traversal
	b.WriteString("pasv_enable=YES\n")
	fmt.Fprintf(&b, "pasv_min_port=%d\n", sc.PasvMinPort)
	fmt.Fprintf(&b, "pasv_max_port=%d\n", sc.PasvMaxPort)
	if strings.TrimSpace(sc.PasvAddress) != "" {
		fmt.Fprintf(&b, "pasv_address=%s\n", strings.TrimSpace(sc.PasvAddress))
		if net.ParseIP(strings.TrimSpace(sc.PasvAddress)) == nil {
			b.WriteString("pasv_addr_resolve=YES\n")
		}
	}

	// Explicit FTPS (TLS) reusing ZeroPanel TLS certificate when present
	certPath := m.cfg.TLSCertPath()
	keyPath := m.cfg.TLSKeyPath()
	_, certErr := os.Stat(certPath)
	_, keyErr := os.Stat(keyPath)
	if sc.TLSEnabled && certErr == nil && keyErr == nil {
		b.WriteString("ssl_enable=YES\n")
		b.WriteString("allow_anon_ssl=NO\n")
		if sc.RequireTLS {
			b.WriteString("force_local_data_ssl=YES\n")
			b.WriteString("force_local_logins_ssl=YES\n")
		} else {
			b.WriteString("force_local_data_ssl=NO\n")
			b.WriteString("force_local_logins_ssl=NO\n")
		}
		b.WriteString("ssl_tlsv1=YES\n")
		b.WriteString("ssl_sslv2=NO\n")
		b.WriteString("ssl_sslv3=NO\n")
		b.WriteString("require_ssl_reuse=NO\n")
		fmt.Fprintf(&b, "rsa_cert_file=%s\n", certPath)
		fmt.Fprintf(&b, "rsa_private_key_file=%s\n", keyPath)
	} else {
		b.WriteString("ssl_enable=NO\n")
	}
	return b.String()
}

func (m *Module) syncAllDiskConfigs(ctx context.Context, sc ServerConfig) error {
	if err := os.MkdirAll(m.userConfigDir(), 0o755); err != nil {
		return err
	}
	if os.Geteuid() == 0 {
		_ = os.MkdirAll("/var/run/vsftpd/empty", 0o755)
	}

	// Write per-user configs and whitelist file
	users, _ := m.store.ListFTPUsers(ctx)
	var enabledNames []string
	activeFiles := make(map[string]bool)
	for _, u := range users {
		uFile := filepath.Join(m.userConfigDir(), u.Username)
		activeFiles[u.Username] = true
		writeVal := "NO"
		if u.Writable {
			writeVal = "YES"
		}
		uContent := fmt.Sprintf("local_root=%s\nwrite_enable=%s\nanon_world_readable_only=NO\n", u.RootDir, writeVal)
		if u.Writable {
			uContent += "cmds_allowed=ABOR,ACCT,ALLO,APPE,CDUP,CWD,DELE,EPRT,EPSV,FEAT,HELP,LIST,MDTM,MKD,MODE,NLST,NOOP,OPTS,PASS,PASV,PORT,PWD,QUIT,REIN,REST,RETR,RMD,RNFR,RNTO,SITE,SIZE,SMNT,STAT,STOR,STOU,STRU,SYST,TYPE,USER,XCUP,XCWD,XMKD,XPWD,XRMD,AUTH,PBSZ,PROT\n"
		}
		if err := os.WriteFile(uFile, []byte(uContent), 0o644); err != nil {
			return err
		}
		if u.Enabled {
			enabledNames = append(enabledNames, u.Username)
		}
	}

	// Remove stale per-user files
	if entries, err := os.ReadDir(m.userConfigDir()); err == nil {
		for _, ent := range entries {
			if !ent.IsDir() && !activeFiles[ent.Name()] {
				_ = os.Remove(filepath.Join(m.userConfigDir(), ent.Name()))
			}
		}
	}

	listData := strings.Join(enabledNames, "\n")
	if listData != "" {
		listData += "\n"
	}
	if err := os.WriteFile(m.userListPath(), []byte(listData), 0o600); err != nil {
		return err
	}

	mainPath := m.mainConfPath()
	if err := os.MkdirAll(filepath.Dir(mainPath), 0o755); err != nil {
		return err
	}
	tmp := mainPath + ".zp.tmp"
	if err := os.WriteFile(tmp, []byte(m.renderMainConfig(sc)), 0o600); err != nil {
		return err
	}
	if err := os.Rename(tmp, mainPath); err != nil {
		_ = os.Remove(tmp)
		return err
	}

	if m.store != nil {
		if raw, err := json.Marshal(sc); err == nil {
			_ = m.store.SetSetting(ctx, ftpConfigSettingKey, string(raw))
		}
	}
	return nil
}

// ensureNologinPAM allows `/sbin/nologin` FTP-only accounts to authenticate via PAM without pam_shells.so rejecting them.
func (m *Module) ensureNologinPAM() {
	if os.Geteuid() != 0 || m.plat.Info().Family == "alpine" {
		return
	}
	if _, err := os.Stat("/etc/pam.d"); err != nil {
		return
	}
	pamPath := "/etc/pam.d/vsftpd"
	bakPath := "/etc/pam.d/vsftpd.zp.bak"
	if orig, err := os.ReadFile(pamPath); err == nil {
		if _, bErr := os.Stat(bakPath); os.IsNotExist(bErr) {
			_ = os.WriteFile(bakPath, orig, 0o644)
		}
		// Comment out pam_shells.so in place so distro PAM stack (pam_unix / common-auth / system-auth) remains native
		var lines []string
		changed := false
		for _, line := range strings.Split(string(orig), "\n") {
			trimmed := strings.TrimSpace(line)
			if !strings.HasPrefix(trimmed, "#") && strings.Contains(trimmed, "pam_shells.so") {
				lines = append(lines, "# Disabled by ZeroPanel for nologin FTP-only accounts: "+line)
				changed = true
			} else {
				lines = append(lines, line)
			}
		}
		if changed {
			_ = os.WriteFile(pamPath, []byte(strings.Join(lines, "\n")), 0o644)
		}
	}
}

func (m *Module) applyFirewallPorts(sc ServerConfig) {
	if os.Geteuid() != 0 {
		return
	}
	_ = m.plat.Firewall().AllowPort(sc.Port, "tcp")
	_ = m.plat.Firewall().ApplyRule(system.FirewallRuleSpec{
		RuleType:  "port",
		Action:    "allow",
		Proto:     "tcp",
		PortRange: fmt.Sprintf("%d-%d", sc.PasvMinPort, sc.PasvMaxPort),
	})
}

func (m *Module) removeFirewallPorts(sc ServerConfig) {
	if os.Geteuid() != 0 {
		return
	}
	_ = m.plat.Firewall().RemovePort(sc.Port, "tcp")
	_ = m.plat.Firewall().RemoveRule(system.FirewallRuleSpec{
		RuleType:  "port",
		Action:    "allow",
		Proto:     "tcp",
		PortRange: fmt.Sprintf("%d-%d", sc.PasvMinPort, sc.PasvMaxPort),
	})
}

func (m *Module) handleStatus(w http.ResponseWriter, r *http.Request) {
	ctx := r.Context()
	installed := IsInstalled(ctx, m.plat, m.store)
	running := false
	ver := ""
	sc := m.loadServerConfig(ctx)

	if installed {
		if os.Geteuid() == 0 {
			if st, err := m.plat.Service().Status("vsftpd"); err == nil {
				running = st.Running
			}
			if _, pkgVer, err := m.plat.Pkg().IsInstalled("vsftpd"); err == nil && pkgVer != "" {
				ver = pkgVer
			} else if bin, ok := lookVsftpdBin(); ok {
				if res, err := m.runner.Run(ctx, 4*time.Second, bin, "-v"); err == nil || res != nil {
					out := strings.TrimSpace(res.Stdout + " " + res.Stderr)
					if idx := strings.Index(out, "version "); idx >= 0 {
						ver = strings.Fields(out[idx+len("version "):])[0]
					}
				}
			}
		} else {
			running = true
			ver = "3.0.5 (dev)"
		}
	}

	users, _ := m.store.ListFTPUsers(ctx)
	if users == nil {
		users = []store.FTPUser{}
	}

	writeJSON(w, http.StatusOK, map[string]any{
		"installed":   installed,
		"running":     running,
		"version":     ver,
		"config_path": m.mainConfPath(),
		"config":      sc,
		"users":       users,
	})
}

func (m *Module) handleInstall(w http.ResponseWriter, r *http.Request) {
	actor, ip := m.actorIP(r)
	tRec, err := m.tasks.Submit(r.Context(), "ftp.install", "pkg", actor, func(bgCtx context.Context, logOut io.Writer, setProgress func(int)) error {
		setProgress(15)
		isRoot := os.Geteuid() == 0
		if isRoot {
			fmt.Fprintln(logOut, "==> 正在通过系统官方软件源安装 vsftpd...")
			if err := m.plat.Pkg().Install(bgCtx, []string{"vsftpd"}, logOut); err != nil {
				_ = m.store.WriteAudit(bgCtx, actor, ip, "ftp.install", "vsftpd", "failed", err.Error())
				return fmt.Errorf("安装 vsftpd 失败: %w", err)
			}
		} else {
			fmt.Fprintln(logOut, "[dev-mode] 模拟安装 vsftpd FTP 服务...")
			if m.store != nil {
				_ = m.store.SetSetting(bgCtx, devInstallSettingKey, "1")
			}
		}

		setProgress(65)
		sc := m.loadServerConfig(bgCtx)
		m.ensureNologinPAM()
		if err := m.syncAllDiskConfigs(bgCtx, sc); err != nil {
			return fmt.Errorf("写入 vsftpd 配置失败: %w", err)
		}
		fmt.Fprintf(logOut, "==> 已生成安全白名单配置 (%s, 控制端口=%d, 被动端口=%d-%d)\n",
			m.mainConfPath(), sc.Port, sc.PasvMinPort, sc.PasvMaxPort)

		m.applyFirewallPorts(sc)
		if isRoot {
			if m.plat.MAC().Enforcing() {
				_ = m.plat.MAC().SetBoolean("ftpd_full_access", true)
			}
			_ = m.plat.Service().Enable("vsftpd")
			if err := m.plat.Service().Restart("vsftpd"); err != nil {
				if sErr := m.plat.Service().Start("vsftpd"); sErr != nil {
					return fmt.Errorf("启动 vsftpd 服务失败: %w", sErr)
				}
			}
		}

		setProgress(100)
		_ = m.store.WriteAudit(bgCtx, actor, ip, "ftp.install", "vsftpd", "success", "")
		fmt.Fprintln(logOut, "==> FTP 服务 (vsftpd) 已启动并就绪！")
		return nil
	})
	if err != nil {
		writeErr(w, http.StatusInternalServerError, "TASK_SUBMIT_FAILED", err.Error())
		return
	}
	writeJSON(w, http.StatusAccepted, map[string]any{"task_id": tRec.ID})
}

func (m *Module) handleUninstall(w http.ResponseWriter, r *http.Request) {
	actor, ip := m.actorIP(r)
	tRec, err := m.tasks.Submit(r.Context(), "ftp.uninstall", "pkg", actor, func(bgCtx context.Context, logOut io.Writer, setProgress func(int)) error {
		setProgress(20)
		sc := m.loadServerConfig(bgCtx)
		if os.Geteuid() == 0 {
			fmt.Fprintln(logOut, "==> 正在停止并禁用 vsftpd 服务...")
			_ = m.plat.Service().Stop("vsftpd")
			_ = m.plat.Service().Disable("vsftpd")
			m.removeFirewallPorts(sc)
			if bak, err := os.ReadFile("/etc/pam.d/vsftpd.zp.bak"); err == nil {
				_ = os.WriteFile("/etc/pam.d/vsftpd", bak, 0o644)
				_ = os.Remove("/etc/pam.d/vsftpd.zp.bak")
			}
			setProgress(55)
			fmt.Fprintln(logOut, "==> 正在卸载 vsftpd 软件包（保留面板中已创建的 FTP 账号记录与网站目录文件）...")
			if err := m.plat.Pkg().Remove(bgCtx, []string{"vsftpd"}, logOut); err != nil {
				return fmt.Errorf("卸载 vsftpd 失败: %w", err)
			}
		} else {
			fmt.Fprintln(logOut, "[dev-mode] 模拟卸载 vsftpd FTP 服务...")
			if m.store != nil {
				_ = m.store.SetSetting(bgCtx, devInstallSettingKey, "0")
			}
		}
		setProgress(100)
		_ = m.store.WriteAudit(bgCtx, actor, ip, "ftp.uninstall", "vsftpd", "success", "")
		fmt.Fprintln(logOut, "==> FTP 服务 (vsftpd) 已卸载。")
		return nil
	})
	if err != nil {
		writeErr(w, http.StatusInternalServerError, "TASK_SUBMIT_FAILED", err.Error())
		return
	}
	writeJSON(w, http.StatusAccepted, map[string]any{"task_id": tRec.ID})
}

func (m *Module) handleServiceAction(w http.ResponseWriter, r *http.Request) {
	action := strings.ToLower(strings.TrimSpace(r.PathValue("action")))
	switch action {
	case "start", "stop", "restart", "reload":
	default:
		writeErr(w, http.StatusBadRequest, "INVALID_ACTION", "不支持的服务动作")
		return
	}
	if os.Geteuid() == 0 {
		var err error
		switch action {
		case "start":
			err = m.plat.Service().Start("vsftpd")
		case "stop":
			err = m.plat.Service().Stop("vsftpd")
		case "restart", "reload":
			err = m.plat.Service().Restart("vsftpd")
		}
		if err != nil {
			writeErr(w, http.StatusInternalServerError, "SERVICE_ACTION_FAILED", err.Error())
			return
		}
	}
	actor, ip := m.actorIP(r)
	_ = m.store.WriteAudit(r.Context(), actor, ip, "ftp.service."+action, "vsftpd", "success", "")
	writeJSON(w, http.StatusOK, map[string]any{"ok": true, "action": action})
}

func (m *Module) handleUpdateConfig(w http.ResponseWriter, r *http.Request) {
	var next ServerConfig
	if err := json.NewDecoder(http.MaxBytesReader(w, r.Body, 8192)).Decode(&next); err != nil {
		writeErr(w, http.StatusBadRequest, "INVALID_JSON", "请求格式无效")
		return
	}
	if next.Port < 1 || next.Port > 65535 {
		writeErr(w, http.StatusBadRequest, "INVALID_PORT", "FTP 监听端口须在 1–65535 之间")
		return
	}
	if next.Port == m.cfg.Server.Port {
		writeErr(w, http.StatusBadRequest, "PORT_CONFLICT", "FTP 端口不能与当前面板端口相同")
		return
	}
	if next.PasvMinPort < 1024 || next.PasvMaxPort > 65535 || next.PasvMaxPort < next.PasvMinPort {
		writeErr(w, http.StatusBadRequest, "INVALID_PASV_RANGE", "被动端口区间须在 1024–65535 且起始端口不大于结束端口")
		return
	}
	next.PasvAddress = strings.TrimSpace(next.PasvAddress)
	if strings.ContainsAny(next.PasvAddress, " \t\r\n'\"`$;&|") {
		writeErr(w, http.StatusBadRequest, "INVALID_PASV_ADDR", "被动模式外网地址包含非法字符")
		return
	}

	ctx := r.Context()
	prev := m.loadServerConfig(ctx)
	if err := m.syncAllDiskConfigs(ctx, next); err != nil {
		writeErr(w, http.StatusInternalServerError, "WRITE_CONFIG_FAILED", err.Error())
		return
	}
	if prev.Port != next.Port || prev.PasvMinPort != next.PasvMinPort || prev.PasvMaxPort != next.PasvMaxPort {
		m.removeFirewallPorts(prev)
		m.applyFirewallPorts(next)
	}
	if os.Geteuid() == 0 {
		_ = m.plat.Service().Restart("vsftpd")
	}

	actor, ip := m.actorIP(r)
	_ = m.store.WriteAudit(ctx, actor, ip, "ftp.update_config", "vsftpd.conf", "success",
		fmt.Sprintf("port=%d pasv=%d-%d tls=%v", next.Port, next.PasvMinPort, next.PasvMaxPort, next.TLSEnabled))
	writeJSON(w, http.StatusOK, map[string]any{"config": next})
}

func (m *Module) handleListUsers(w http.ResponseWriter, r *http.Request) {
	users, err := m.store.ListFTPUsers(r.Context())
	if err != nil {
		writeErr(w, http.StatusInternalServerError, "DB_ERROR", err.Error())
		return
	}
	if users == nil {
		users = []store.FTPUser{}
	}
	writeJSON(w, http.StatusOK, map[string]any{"items": users})
}

func validateFTPRootDir(raw string) (string, error) {
	if strings.ContainsAny(raw, "\r\n\x00") {
		return "", errors.New("FTP 根目录不能包含换行符或空字符")
	}
	cleaned := filepath.Clean(strings.TrimSpace(raw))
	if !filepath.IsAbs(cleaned) {
		return "", errors.New("FTP 根目录必须为绝对路径（如 /var/www/example.com）")
	}
	forbidden := []string{"/", "/etc", "/proc", "/sys", "/dev", "/boot", "/run", "/root", "/var/lib/zeropanel"}
	for _, f := range forbidden {
		if cleaned == f || (f != "/" && strings.HasPrefix(cleaned, f+"/")) {
			return "", fmt.Errorf("出于系统安全保护，禁止将 FTP 根目录指向系统敏感路径 %s", f)
		}
	}
	return cleaned, nil
}

func (m *Module) handleCreateUser(w http.ResponseWriter, r *http.Request) {
	var req struct {
		Username string `json:"username"`
		Password string `json:"password"`
		RootDir  string `json:"root_dir"`
		Writable *bool  `json:"writable"`
		Remark   string `json:"remark"`
	}
	if err := json.NewDecoder(http.MaxBytesReader(w, r.Body, 8192)).Decode(&req); err != nil {
		writeErr(w, http.StatusBadRequest, "INVALID_JSON", "请求格式无效")
		return
	}
	uname := strings.ToLower(strings.TrimSpace(req.Username))
	if !ftpUsernameRe.MatchString(uname) {
		writeErr(w, http.StatusBadRequest, "INVALID_USERNAME", "FTP 用户名须以小写字母开头，仅含小写字母、数字、下划线或连字符（3–29 位）")
		return
	}
	if forbiddenFTPUsers[uname] || strings.HasPrefix(uname, "zp_") {
		writeErr(w, http.StatusBadRequest, "FORBIDDEN_USERNAME", fmt.Sprintf("用户名 %q 为系统或站点隔离保留账号，请换用其他 FTP 账号名", uname))
		return
	}
	cleanDir, err := validateFTPRootDir(req.RootDir)
	if err != nil {
		writeErr(w, http.StatusBadRequest, "INVALID_ROOT_DIR", err.Error())
		return
	}

	plainPass := strings.TrimSpace(req.Password)
	if plainPass == "" {
		plainPass, err = security.GeneratePassword(16)
		if err != nil {
			writeErr(w, http.StatusInternalServerError, "RNG_ERROR", err.Error())
			return
		}
	} else if len(plainPass) < 8 {
		writeErr(w, http.StatusBadRequest, "WEAK_PASSWORD", "FTP 密码长度至少为 8 位")
		return
	} else if strings.ContainsAny(plainPass, "\r\n\x00") {
		writeErr(w, http.StatusBadRequest, "INVALID_PASSWORD", "FTP 密码不能包含换行符或空字符")
		return
	}

	writable := true
	if req.Writable != nil {
		writable = *req.Writable
	}

	if os.Geteuid() == 0 {
		if exists, managed := inspectOSPasswdAccount(uname); exists && !managed {
			writeErr(w, http.StatusConflict, "OS_USER_CONFLICT", fmt.Sprintf("系统中已存在同名非 FTP 系统账号 %q，请更换用户名", uname))
			return
		}
		if err := m.ensureOSFTPAccount(r.Context(), uname, plainPass, cleanDir, writable); err != nil {
			writeErr(w, http.StatusInternalServerError, "OS_USER_FAILED", err.Error())
			return
		}
	} else {
		_ = os.MkdirAll(cleanDir, 0o755)
	}

	encPass := ""
	if m.sealBox != nil {
		encPass, err = m.sealBox.Encrypt(ftpSecretPurpose, []byte(plainPass))
		if err != nil {
			writeErr(w, http.StatusInternalServerError, "ENCRYPT_FAILED", err.Error())
			return
		}
	}

	created, err := m.store.CreateFTPUser(r.Context(), &store.FTPUser{
		Username:    uname,
		PasswordEnc: encPass,
		RootDir:     cleanDir,
		Writable:    writable,
		Enabled:     true,
		Remark:      strings.TrimSpace(req.Remark),
	})
	if err != nil {
		writeErr(w, http.StatusConflict, "CREATE_USER_FAILED", "FTP 账号已存在或写入失败: "+err.Error())
		return
	}

	sc := m.loadServerConfig(r.Context())
	_ = m.syncAllDiskConfigs(r.Context(), sc)

	actor, ip := m.actorIP(r)
	_ = m.store.WriteAudit(r.Context(), actor, ip, "ftp.create_user", uname, "success", "dir="+cleanDir)
	writeJSON(w, http.StatusCreated, map[string]any{
		"item":     created,
		"password": plainPass,
	})
}

func (m *Module) handleUpdateUser(w http.ResponseWriter, r *http.Request) {
	id, err := strconv.ParseInt(r.PathValue("id"), 10, 64)
	if err != nil {
		writeErr(w, http.StatusBadRequest, "INVALID_ID", "无效的账号 ID")
		return
	}
	existing, err := m.store.GetFTPUser(r.Context(), id)
	if err != nil {
		writeErr(w, http.StatusNotFound, "USER_NOT_FOUND", "FTP 账号不存在")
		return
	}

	var req struct {
		RootDir  string `json:"root_dir"`
		Writable *bool  `json:"writable"`
		Enabled  *bool  `json:"enabled"`
		Password string `json:"password"`
		Remark   string `json:"remark"`
	}
	if err := json.NewDecoder(http.MaxBytesReader(w, r.Body, 8192)).Decode(&req); err != nil {
		writeErr(w, http.StatusBadRequest, "INVALID_JSON", "请求格式无效")
		return
	}

	if strings.TrimSpace(req.RootDir) != "" {
		cleanDir, err := validateFTPRootDir(req.RootDir)
		if err != nil {
			writeErr(w, http.StatusBadRequest, "INVALID_ROOT_DIR", err.Error())
			return
		}
		existing.RootDir = cleanDir
	}
	if req.Writable != nil {
		existing.Writable = *req.Writable
	}
	if req.Enabled != nil {
		existing.Enabled = *req.Enabled
	}
	existing.Remark = strings.TrimSpace(req.Remark)

	newPlain := strings.TrimSpace(req.Password)
	if newPlain != "" {
		if len(newPlain) < 8 {
			writeErr(w, http.StatusBadRequest, "WEAK_PASSWORD", "新密码长度至少为 8 位")
			return
		}
		if strings.ContainsAny(newPlain, "\r\n\x00") {
			writeErr(w, http.StatusBadRequest, "INVALID_PASSWORD", "FTP 密码不能包含换行符或空字符")
			return
		}
		if m.sealBox != nil {
			enc, err := m.sealBox.Encrypt(ftpSecretPurpose, []byte(newPlain))
			if err != nil {
				writeErr(w, http.StatusInternalServerError, "ENCRYPT_FAILED", err.Error())
				return
			}
			existing.PasswordEnc = enc
		}
	}

	if os.Geteuid() == 0 {
		if err := m.ensureOSFTPAccount(r.Context(), existing.Username, newPlain, existing.RootDir, existing.Writable); err != nil {
			writeErr(w, http.StatusInternalServerError, "OS_USER_FAILED", err.Error())
			return
		}
	}

	if err := m.store.UpdateFTPUser(r.Context(), existing); err != nil {
		writeErr(w, http.StatusInternalServerError, "DB_ERROR", err.Error())
		return
	}

	sc := m.loadServerConfig(r.Context())
	_ = m.syncAllDiskConfigs(r.Context(), sc)

	actor, ip := m.actorIP(r)
	_ = m.store.WriteAudit(r.Context(), actor, ip, "ftp.update_user", existing.Username, "success", "dir="+existing.RootDir)
	writeJSON(w, http.StatusOK, map[string]any{"item": existing})
}

func (m *Module) handleRevealPassword(w http.ResponseWriter, r *http.Request) {
	id, err := strconv.ParseInt(r.PathValue("id"), 10, 64)
	if err != nil {
		writeErr(w, http.StatusBadRequest, "INVALID_ID", "无效的账号 ID")
		return
	}
	u, err := m.store.GetFTPUser(r.Context(), id)
	if err != nil {
		writeErr(w, http.StatusNotFound, "USER_NOT_FOUND", "FTP 账号不存在")
		return
	}
	if m.sealBox == nil || u.PasswordEnc == "" {
		writeErr(w, http.StatusNotFound, "NO_SAVED_SECRET", "未找到加密保存的密码记录，请直接重置新密码")
		return
	}
	plain, err := m.sealBox.Decrypt(ftpSecretPurpose, u.PasswordEnc)
	if err != nil {
		writeErr(w, http.StatusInternalServerError, "DECRYPT_FAILED", err.Error())
		return
	}
	actor, ip := m.actorIP(r)
	_ = m.store.WriteAudit(r.Context(), actor, ip, "ftp.reveal_password", u.Username, "success", "")
	writeJSON(w, http.StatusOK, map[string]any{"username": u.Username, "password": string(plain)})
}

func (m *Module) handleDeleteUser(w http.ResponseWriter, r *http.Request) {
	id, err := strconv.ParseInt(r.PathValue("id"), 10, 64)
	if err != nil {
		writeErr(w, http.StatusBadRequest, "INVALID_ID", "无效的账号 ID")
		return
	}
	u, err := m.store.GetFTPUser(r.Context(), id)
	if err != nil {
		writeErr(w, http.StatusNotFound, "USER_NOT_FOUND", "FTP 账号不存在")
		return
	}

	if err := m.store.DeleteFTPUser(r.Context(), id); err != nil {
		writeErr(w, http.StatusInternalServerError, "DB_ERROR", err.Error())
		return
	}
	sc := m.loadServerConfig(r.Context())
	_ = m.syncAllDiskConfigs(r.Context(), sc)

	if os.Geteuid() == 0 {
		if exists, managed := inspectOSPasswdAccount(u.Username); exists && managed {
			if m.plat.Info().Family == "alpine" {
				_, _ = m.runner.Run(r.Context(), 10*time.Second, "deluser", u.Username)
			} else {
				_, _ = m.runner.Run(r.Context(), 10*time.Second, "userdel", u.Username)
			}
		}
	}

	actor, ip := m.actorIP(r)
	_ = m.store.WriteAudit(r.Context(), actor, ip, "ftp.delete_user", u.Username, "success", "")
	writeJSON(w, http.StatusOK, map[string]any{"deleted": true})
}

func (m *Module) handleGetLogs(w http.ResponseWriter, r *http.Request) {
	var logs string
	for _, logFile := range []string{"/var/log/vsftpd.log", "/var/log/xferlog"} {
		if raw, err := os.ReadFile(logFile); err == nil && len(raw) > 0 {
			lines := strings.Split(strings.TrimRight(string(raw), "\n"), "\n")
			if len(lines) > 150 {
				lines = lines[len(lines)-150:]
			}
			logs = strings.Join(lines, "\n")
			break
		}
	}
	if logs == "" {
		if os.Geteuid() == 0 {
			logs, _ = m.plat.Service().Logs("vsftpd", 150)
		} else {
			logs = "[dev-mode] FTP (vsftpd) simulation active. Config: " + m.mainConfPath()
		}
	}
	writeJSON(w, http.StatusOK, map[string]any{"logs": logs})
}

func inspectOSPasswdAccount(username string) (exists bool, managedByZeroPanel bool) {
	f, err := os.Open("/etc/passwd")
	if err != nil {
		return false, false
	}
	defer f.Close()
	sc := bufio.NewScanner(f)
	prefix := username + ":"
	for sc.Scan() {
		line := sc.Text()
		if strings.HasPrefix(line, prefix) {
			parts := strings.Split(line, ":")
			gecos := ""
			if len(parts) >= 5 {
				gecos = parts[4]
			}
			return true, strings.Contains(gecos, gecosManagedMarker)
		}
	}
	return false, false
}

func resolveNologinShell() string {
	for _, s := range []string{"/usr/sbin/nologin", "/sbin/nologin", "/bin/false"} {
		if _, err := os.Stat(s); err == nil {
			return s
		}
	}
	return "/sbin/nologin"
}

func lookupGroupNameByGID(gid uint32) string {
	f, err := os.Open("/etc/group")
	if err != nil {
		return ""
	}
	defer f.Close()
	target := strconv.FormatUint(uint64(gid), 10)
	sc := bufio.NewScanner(f)
	for sc.Scan() {
		parts := strings.Split(sc.Text(), ":")
		if len(parts) >= 3 && parts[2] == target {
			return parts[0]
		}
	}
	return ""
}

func (m *Module) ensureOSFTPAccount(ctx context.Context, username, plainPassword, rootDir string, writable bool) error {
	dirExisted := true
	if _, err := os.Stat(rootDir); os.IsNotExist(err) {
		dirExisted = false
		if err := os.MkdirAll(rootDir, 0o755); err != nil {
			return err
		}
	}

	exists, _ := inspectOSPasswdAccount(username)
	shell := resolveNologinShell()
	if !exists {
		if m.plat.Info().Family == "alpine" {
			if _, err := m.runner.Run(ctx, 15*time.Second, "adduser", "-D", "-H", "-h", rootDir, "-s", shell, "-g", gecosManagedMarker, username); err != nil {
				return fmt.Errorf("创建 FTP 系统隔离账号失败: %w", err)
			}
		} else {
			if _, err := m.runner.Run(ctx, 15*time.Second, "useradd", "-M", "-d", rootDir, "-s", shell, "-c", gecosManagedMarker, username); err != nil {
				return fmt.Errorf("创建 FTP 系统隔离账号失败: %w", err)
			}
		}
	}

	if plainPassword != "" {
		if strings.ContainsAny(username, ":\r\n\x00") || strings.ContainsAny(plainPassword, "\r\n\x00") {
			return errors.New("FTP 用户名或密码包含非法控制字符")
		}
		cmd := osexec.CommandContext(ctx, "chpasswd")
		cmd.Stdin = strings.NewReader(username + ":" + plainPassword + "\n")
		var stderr bytes.Buffer
		cmd.Stderr = &stderr
		if err := cmd.Run(); err != nil {
			return fmt.Errorf("设置 FTP 账号密码失败: %s (%w)", strings.TrimSpace(stderr.String()), err)
		}
	}

	// Isolate FTP OS accounts into group `zp_ftp` and deny SSH TCP forwarding/TTY via sshd_config.d
	// so nologin FTP accounts cannot be abused via `ssh -N -L` to tunnel into loopback services.
	m.hardenFTPAccountSSH(ctx, username)

	// Share directory access cleanly: if newly created dir, grant user ownership; if existingzp_* site dir, join group & set group rwx
	if st, err := os.Stat(rootDir); err == nil {
		if sysSt, ok := st.Sys().(*syscall.Stat_t); ok {
			if !dirExisted && writable {
				if uInfo, uErr := m.plat.Users().Lookup(username); uErr == nil {
					_ = os.Chown(rootDir, uInfo.UID, uInfo.GID)
				}
			} else if sysSt.Gid > 0 {
				grp := lookupGroupNameByGID(sysSt.Gid)
				if strings.HasPrefix(grp, "zp_") {
					if m.plat.Info().Family == "alpine" {
						_, _ = m.runner.Run(ctx, 8*time.Second, "addgroup", username, grp)
					} else {
						_, _ = m.runner.Run(ctx, 8*time.Second, "usermod", "-aG", grp, username)
					}
					if writable {
						_ = os.Chmod(rootDir, st.Mode().Perm()|0o775)
					}
				}
			}
		}
	}
	return nil
}

func (m *Module) hardenFTPAccountSSH(ctx context.Context, username string) {
	if os.Geteuid() != 0 || m.runner == nil {
		return
	}
	const ftpGroup = "zp_ftp"
	if m.plat.Info().Family == "alpine" {
		_, _ = m.runner.Run(ctx, 8*time.Second, "addgroup", "-S", ftpGroup)
		_, _ = m.runner.Run(ctx, 8*time.Second, "addgroup", username, ftpGroup)
	} else {
		_, _ = m.runner.Run(ctx, 8*time.Second, "groupadd", "-f", "-r", ftpGroup)
		_, _ = m.runner.Run(ctx, 8*time.Second, "usermod", "-aG", ftpGroup, username)
	}
	const sshdDropDir = "/etc/ssh/sshd_config.d"
	if st, err := os.Stat(sshdDropDir); err == nil && st.IsDir() {
		confPath := filepath.Join(sshdDropDir, "99-zeropanel-ftp.conf")
		if _, err := os.Stat(confPath); os.IsNotExist(err) {
			content := "# Managed by ZeroPanel — block SSH tunneling & TTY for FTP-only OS accounts\n" +
				"Match Group zp_ftp\n" +
				"    AllowTcpForwarding no\n" +
				"    AllowAgentForwarding no\n" +
				"    X11Forwarding no\n" +
				"    PermitTTY no\n" +
				"    ForceCommand /sbin/nologin\n"
			if os.WriteFile(confPath, []byte(content), 0o644) == nil {
				_ = m.plat.Service().Reload("sshd")
				_ = m.plat.Service().Reload("ssh")
			}
		}
	}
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

func writeErr(w http.ResponseWriter, status int, code, message string) {
	writeJSON(w, status, map[string]any{
		"error": map[string]any{
			"code":    code,
			"message": message,
			"detail":  map[string]any{},
		},
	})
}
