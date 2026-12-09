package cli

import (
	"context"
	"crypto/x509"
	"encoding/pem"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"net"
	"net/http"
	"os"
	osexec "os/exec"
	"path/filepath"
	"strings"
	"time"

	"github.com/shirou/gopsutil/v4/disk"

	"github.com/NotPeppa/ZeroPanel/internal/auth"
	"github.com/NotPeppa/ZeroPanel/internal/config"
	"github.com/NotPeppa/ZeroPanel/internal/ipc"
	"github.com/NotPeppa/ZeroPanel/internal/lifecycle"
	"github.com/NotPeppa/ZeroPanel/internal/module/website"
	"github.com/NotPeppa/ZeroPanel/internal/node"
	"github.com/NotPeppa/ZeroPanel/internal/notify"
	"github.com/NotPeppa/ZeroPanel/internal/security"
	"github.com/NotPeppa/ZeroPanel/internal/server"
	"github.com/NotPeppa/ZeroPanel/internal/store"
	"github.com/NotPeppa/ZeroPanel/internal/system"
	"github.com/NotPeppa/ZeroPanel/internal/system/platform"
	"github.com/NotPeppa/ZeroPanel/internal/system/svc"
	"github.com/NotPeppa/ZeroPanel/internal/version"
)

const ServiceName = "zeropanel"

// Actions implements all panel management operations shared by the interactive menu and subcommands (§10.2).
type Actions struct {
	ConfigPath string
	Platform   system.Platform
	Out        io.Writer
}

func NewActions(cfgPath string, out io.Writer) *Actions {
	if out == nil {
		out = os.Stdout
	}
	logger := slog.New(slog.NewTextHandler(io.Discard, nil))
	return &Actions{
		ConfigPath: config.ResolvePath(cfgPath),
		Platform:   platform.Detect(logger),
		Out:        out,
	}
}

type PanelState struct {
	Running       bool
	CorePID       int
	GatewayPID    int
	Version       string
	Role          string
	SafeMode      bool
	TLSMode       string
	Port          int
	Entry         string
	AccessURL     string
	AdminUsername string
	OSSummary     string
}

func (a *Actions) InspectState(ctx context.Context) (*PanelState, error) {
	cfg, err := config.Load(a.ConfigPath)
	if err != nil {
		return nil, err
	}
	st := &PanelState{
		Version:   version.Short(),
		Role:      cfg.Node.Role,
		SafeMode:  cfg.Node.SafeMode,
		TLSMode:   cfg.Server.TLSMode,
		Port:      cfg.Server.Port,
		Entry:     cfg.Server.Entry,
		AccessURL: cfg.AccessURL(""),
		OSSummary: a.Platform.Info().Summary(),
	}

	// Prefer live query over core.sock when daemon is running (§10.2).
	cli := ipc.NewClient(cfg.CoreSocketPath())
	if live, err := cli.CLIStatus(ctx); err == nil {
		st.Running = true
		st.CorePID = live.CorePID
		st.GatewayPID = live.GatewayPID
		st.AdminUsername = live.AdminUsername
		st.AccessURL = live.AccessURL
		return st, nil
	}

	// Fallback to offline SQLite inspection if daemon is stopped.
	if _, err := os.Stat(cfg.DBPath()); err == nil {
		if db, err := store.Open(cfg.DBPath()); err == nil {
			defer db.Close()
			if u, err := db.GetPrimaryAdmin(ctx); err == nil {
				st.AdminUsername = u.Username
			}
		}
	}
	return st, nil
}

func (a *Actions) Start() error {
	return a.Platform.Service().Start(ServiceName)
}

func (a *Actions) Stop() error {
	return a.Platform.Service().Stop(ServiceName)
}

func (a *Actions) Restart() error {
	return a.Platform.Service().Restart(ServiceName)
}

func (a *Actions) PrintInfo(ctx context.Context) error {
	st, err := a.InspectState(ctx)
	if err != nil {
		return err
	}
	runText := "已停止"
	if st.Running {
		runText = fmt.Sprintf("运行中 (core pid=%d, gateway pid=%d)", st.CorePID, st.GatewayPID)
	}
	fmt.Fprintln(a.Out, "-------------------------------------------------------")
	fmt.Fprintf(a.Out, " 面板版本:   v%s\n", st.Version)
	fmt.Fprintf(a.Out, " 运行状态:   %s\n", runText)
	fmt.Fprintf(a.Out, " 节点角色:   %s\n", st.Role)
	fmt.Fprintf(a.Out, " 系统平台:   %s\n", st.OSSummary)
	fmt.Fprintf(a.Out, " 访问地址:   %s\n", st.AccessURL)
	fmt.Fprintf(a.Out, " 监听端口:   %d (TLS: %s)\n", st.Port, st.TLSMode)
	fmt.Fprintf(a.Out, " 安全入口:   %s\n", st.Entry)
	fmt.Fprintf(a.Out, " 安全模式:   %v\n", st.SafeMode)
	if st.AdminUsername != "" {
		fmt.Fprintf(a.Out, " 管理员账号: %s\n", st.AdminUsername)
	}
	if st.SafeMode {
		fmt.Fprintf(a.Out, " SSH 隧道:   ssh -L %d:127.0.0.1:%d root@<服务器IP>\n", st.Port, st.Port)
	}
	fmt.Fprintln(a.Out, "-------------------------------------------------------")
	return nil
}

// ResetPassword updates the primary admin password via core.sock if running, or directly in SQLite when stopped.
func (a *Actions) ResetPassword(ctx context.Context, newPass string) (string, error) {
	if strings.TrimSpace(newPass) == "" {
		generated, err := security.GeneratePassword(16)
		if err != nil {
			return "", err
		}
		newPass = generated
	}
	if len(newPass) < 6 {
		return "", errors.New("密码长度至少需要 6 位")
	}

	cfg, err := config.Load(a.ConfigPath)
	if err != nil {
		return "", err
	}

	cli := ipc.NewClient(cfg.CoreSocketPath())
	if _, hErr := cli.Health(ctx); hErr == nil {
		if err := cli.PostJSON(ctx, "/_cli/passwd", map[string]string{"password": newPass}, nil); err != nil {
			return "", err
		}
		return newPass, nil
	}

	db, err := store.Open(cfg.DBPath())
	if err != nil {
		return "", err
	}
	defer db.Close()

	u, err := db.GetPrimaryAdmin(ctx)
	if err != nil {
		return "", err
	}
	hash, err := security.HashPassword(newPass)
	if err != nil {
		return "", err
	}
	if err := db.UpdateUserPassword(ctx, u.ID, hash); err != nil {
		return "", err
	}
	_ = db.WriteAudit(ctx, "root(cli-offline)", "127.0.0.1", "user.reset_password", u.Username, "success", "")
	return newPass, nil
}

func (a *Actions) ChangeUsername(ctx context.Context, newUsername string) error {
	newUsername = strings.TrimSpace(newUsername)
	if err := security.ValidateAdminUsername(newUsername); err != nil {
		return err
	}
	cfg, err := config.Load(a.ConfigPath)
	if err != nil {
		return err
	}

	cli := ipc.NewClient(cfg.CoreSocketPath())
	if _, hErr := cli.Health(ctx); hErr == nil {
		return cli.PostJSON(ctx, "/_cli/username", map[string]string{"username": newUsername}, nil)
	}

	db, err := store.Open(cfg.DBPath())
	if err != nil {
		return err
	}
	defer db.Close()
	u, err := db.GetPrimaryAdmin(ctx)
	if err != nil {
		return err
	}
	if err := db.UpdateUsername(ctx, u.ID, newUsername); err != nil {
		return err
	}
	_ = db.WriteAudit(ctx, "root(cli-offline)", "127.0.0.1", "user.change_username", newUsername, "success", "from="+u.Username)
	return nil
}

func (a *Actions) ChangePort(ctx context.Context, newPort int) (string, error) {
	if newPort < 1 || newPort > 65535 {
		return "", errors.New("端口号必须在 1 到 65535 之间")
	}
	cfg, err := config.Load(a.ConfigPath)
	if err != nil {
		return "", err
	}
	if cfg.Server.Port != newPort {
		if err := checkPortAvailable(cfg.EffectiveListen(), newPort); err != nil {
			return "", fmt.Errorf("端口 %d 已被占用或无法绑定: %w", newPort, err)
		}
	}
	oldPort := cfg.Server.Port
	cfg.Server.Port = newPort
	if err := cfg.Save(a.ConfigPath); err != nil {
		return "", err
	}
	if os.Geteuid() == 0 {
		_ = a.Platform.Firewall().AllowPort(newPort, "tcp")
		if oldPort != newPort {
			_ = a.Platform.Firewall().RemovePort(oldPort, "tcp")
		}
		if a.Platform.MAC().Enforcing() {
			_ = a.Platform.MAC().AllowHTTPPort(newPort)
		}
	}
	a.tryRestartIfRunning(ctx, cfg)
	return cfg.AccessURL(""), nil
}

func (a *Actions) ChangeEntry(ctx context.Context, newEntry string) (string, error) {
	newEntry = strings.TrimSpace(newEntry)
	if newEntry == "" {
		generated, err := config.GenerateRandomEntry(config.DefaultEntryLen)
		if err != nil {
			return "", err
		}
		newEntry = generated
	} else {
		newEntry = config.NormalizeEntry(newEntry)
	}

	cfg, err := config.Load(a.ConfigPath)
	if err != nil {
		return "", err
	}
	cfg.Server.Entry = newEntry
	if err := cfg.Validate(); err != nil {
		return "", err
	}
	if err := cfg.Save(a.ConfigPath); err != nil {
		return "", err
	}
	a.tryRestartIfRunning(ctx, cfg)
	return cfg.AccessURL(""), nil
}

func (a *Actions) ClearWhitelist(ctx context.Context) error {
	cfg, err := config.Load(a.ConfigPath)
	if err != nil {
		return err
	}
	cli := ipc.NewClient(cfg.CoreSocketPath())
	if _, hErr := cli.Health(ctx); hErr == nil {
		return cli.PostJSON(ctx, "/_cli/whitelist-clear", nil, nil)
	}
	db, err := store.Open(cfg.DBPath())
	if err != nil {
		return err
	}
	defer db.Close()
	return db.DeleteSetting(ctx, "ip_whitelist")
}

func (a *Actions) Disable2FA(ctx context.Context) error {
	cfg, err := config.Load(a.ConfigPath)
	if err != nil {
		return err
	}
	cli := ipc.NewClient(cfg.CoreSocketPath())
	if _, hErr := cli.Health(ctx); hErr == nil {
		return cli.PostJSON(ctx, "/_cli/2fa-off", nil, nil)
	}
	db, err := store.Open(cfg.DBPath())
	if err != nil {
		return err
	}
	defer db.Close()
	u, err := db.GetPrimaryAdmin(ctx)
	if err != nil {
		return err
	}
	return db.DisableUser2FA(ctx, u.ID)
}

func (a *Actions) DisableOIDC(ctx context.Context) error {
	cfg, err := config.Load(a.ConfigPath)
	if err != nil {
		return err
	}
	cli := ipc.NewClient(cfg.CoreSocketPath())
	if _, hErr := cli.Health(ctx); hErr == nil {
		return cli.PostJSON(ctx, "/_cli/oidc-off", nil, nil)
	}
	db, err := store.Open(cfg.DBPath())
	if err != nil {
		return err
	}
	defer db.Close()
	return auth.DisableOIDCInStore(ctx, db)
}

func (a *Actions) SetSafeMode(ctx context.Context, enable *bool) (bool, string, error) {
	cfg, err := config.Load(a.ConfigPath)
	if err != nil {
		return false, "", err
	}
	if enable == nil {
		cfg.Node.SafeMode = !cfg.Node.SafeMode
	} else {
		cfg.Node.SafeMode = *enable
	}
	if err := cfg.Save(a.ConfigPath); err != nil {
		return false, "", err
	}
	a.tryRestartIfRunning(ctx, cfg)
	return cfg.Node.SafeMode, cfg.AccessURL(""), nil
}

func (a *Actions) ShowLogs(lines int) error {
	if lines <= 0 {
		lines = 50
	}
	cfg, err := config.Load(a.ConfigPath)
	if err != nil {
		return err
	}
	raw, err := os.ReadFile(cfg.PanelLogPath())
	if err != nil {
		if errors.Is(err, os.ErrNotExist) {
			fmt.Fprintln(a.Out, "(暂无日志文件)")
			return nil
		}
		return err
	}
	all := strings.Split(strings.TrimRight(string(raw), "\n"), "\n")
	if len(all) > lines {
		all = all[len(all)-lines:]
	}
	for _, l := range all {
		fmt.Fprintln(a.Out, l)
	}
	return nil
}

// Doctor runs panel self-diagnostics and optionally repairs permissions/service files (§10.8).
func (a *Actions) Doctor(ctx context.Context, fix bool) error {
	fmt.Fprintln(a.Out, "开始执行 ZeroPanel 自检...")
	issues := 0

	cfg, err := config.Load(a.ConfigPath)
	if err != nil {
		fmt.Fprintf(a.Out, " [✗] 配置文件检查失败 (%s): %v\n", a.ConfigPath, err)
		return err
	}
	fmt.Fprintf(a.Out, " [✓] 配置文件格式有效 (%s)\n", a.ConfigPath)

	// 1. Daemon, Gateway & Service Unit consistency
	daemonRunning := false
	cli := ipc.NewClient(cfg.CoreSocketPath())
	if st, err := cli.Health(ctx); err == nil {
		daemonRunning = true
		if cfg.Node.Role != "agent" && st.GatewayPID <= 0 {
			issues++
			fmt.Fprintf(a.Out, " [!] Core 运行中 (pid=%d)，但 Gateway 未就绪\n", st.CorePID)
		} else {
			fmt.Fprintf(a.Out, " [✓] 服务进程运行正常 (core pid=%d, gateway pid=%d, version=v%s)\n", st.CorePID, st.GatewayPID, st.Version)
		}
	} else {
		issues++
		fmt.Fprintf(a.Out, " [!] 守护进程未在运行 (%v)\n", err)
	}

	if os.Geteuid() == 0 && a.Platform.Service().Name() != "none" {
		exe, _ := os.Executable()
		if exe == "" {
			exe = "/usr/local/bin/zp"
		}
		args := []string{"serve"}
		if a.ConfigPath != config.DefaultConfigPath {
			args = append(args, "--config", a.ConfigPath)
		}
		spec := system.ServiceSpec{
			Name:        ServiceName,
			Description: "ZeroPanel",
			Binary:      exe,
			Args:        args,
			LogPath:     filepath.Join(cfg.Paths.LogDir, "stdout.log"),
		}
		var unitFile, expected string
		switch a.Platform.Service().Name() {
		case "systemd":
			unitFile = "/etc/systemd/system/zeropanel.service"
			expected = svc.RenderSystemdUnit(spec)
		case "openrc":
			unitFile = "/etc/init.d/zeropanel"
			expected = svc.RenderOpenRCScript(spec)
		}
		if unitFile != "" {
			if raw, err := os.ReadFile(unitFile); err != nil || string(raw) != expected {
				issues++
				if fix {
					if err := a.Platform.Service().Install(spec); err == nil {
						fmt.Fprintf(a.Out, " [✓] 已修复同步系统服务文件 (%s)\n", unitFile)
						issues--
					} else {
						fmt.Fprintf(a.Out, " [!] 修复系统服务文件失败 (%s): %v\n", unitFile, err)
					}
				} else {
					fmt.Fprintf(a.Out, " [!] 系统服务文件缺失或与当前二进制不一致 (%s，可使用 --fix 修复)\n", unitFile)
				}
			} else {
				fmt.Fprintf(a.Out, " [✓] 系统服务文件一致 (%s)\n", unitFile)
			}
		}
	}

	// 2. Network port reachability & Firewall / SELinux
	if daemonRunning && cfg.Node.Role != "agent" {
		probeHost := cfg.EffectiveListen()
		if probeHost == "0.0.0.0" || probeHost == "::" {
			probeHost = "127.0.0.1"
		}
		probeAddr := net.JoinHostPort(probeHost, fmt.Sprintf("%d", cfg.Server.Port))
		if conn, err := net.DialTimeout("tcp", probeAddr, 2*time.Second); err != nil {
			issues++
			fmt.Fprintf(a.Out, " [!] 面板监听端口无法连接 (%s): %v\n", probeAddr, err)
		} else {
			_ = conn.Close()
			fmt.Fprintf(a.Out, " [✓] 面板端口监听正常 (%s, 防火墙后端: %s)\n", probeAddr, a.Platform.Firewall().Name())
		}
		if fix && os.Geteuid() == 0 {
			_ = a.Platform.Firewall().AllowPort(cfg.Server.Port, "tcp")
			if a.Platform.MAC().Enforcing() {
				_ = a.Platform.MAC().AllowHTTPPort(cfg.Server.Port)
			}
		}
	}
	if a.Platform.MAC().Name() == "selinux" {
		fmt.Fprintf(a.Out, " [✓] SELinux 状态已识别 (enforcing=%v)\n", a.Platform.MAC().Enforcing())
	}

	// 3. Data directory & sensitive file permissions (0600)
	if stDir, err := os.Stat(cfg.Paths.DataDir); err == nil {
		dirPerm := stDir.Mode().Perm()
		if dirPerm&0o006 != 0 || dirPerm&0o060 != 0 {
			issues++
			if fix {
				_ = os.Chmod(cfg.Paths.DataDir, 0o711)
				fmt.Fprintf(a.Out, " [✓] 已收紧数据目录权限 %s (%04o -> 0711)\n", cfg.Paths.DataDir, dirPerm)
				issues--
			} else {
				fmt.Fprintf(a.Out, " [!] 数据目录权限过宽 %s (%04o，非特权用户不应可枚举目录，建议 0711)\n", cfg.Paths.DataDir, dirPerm)
			}
		} else {
			fmt.Fprintf(a.Out, " [✓] 数据目录隔离权限正常 (%04o)\n", dirPerm)
		}
	}
	for _, secretFile := range []string{cfg.DBPath(), cfg.SecretKeyPath(), cfg.IdentityKeyPath()} {
		info, err := os.Stat(secretFile)
		if err != nil {
			issues++
			fmt.Fprintf(a.Out, " [!] 缺少核心文件 %s\n", secretFile)
			continue
		}
		perm := info.Mode().Perm()
		if perm != 0o600 {
			issues++
			if fix {
				_ = os.Chmod(secretFile, 0o600)
				fmt.Fprintf(a.Out, " [✓] 已修复文件权限 %s (%04o -> 0600)\n", secretFile, perm)
				issues--
			} else {
				fmt.Fprintf(a.Out, " [!] 文件权限过宽 %s: 当前 %04o，应为 0600 (可使用 --fix 修复)\n", secretFile, perm)
			}
		} else {
			fmt.Fprintf(a.Out, " [✓] 敏感文件权限正常 %s (0600)\n", filepath.Base(secretFile))
		}
	}

	// 4. SQLite integrity check, PHP site ownership check (§9.3.1), & pending rollback journal check
	if db, err := store.Open(cfg.DBPath()); err == nil {
		if err := db.IntegrityCheck(ctx); err != nil {
			issues++
			fmt.Fprintf(a.Out, " [✗] 数据库完整性检查异常: %v\n", err)
		} else {
			fmt.Fprintf(a.Out, " [✓] SQLite PRAGMA integrity_check 通过\n")
		}
		if sites, err := db.ListSites(ctx); err == nil {
			activeEng, _ := db.GetActiveWebServer(ctx)
			for _, site := range sites {
				if (site.SiteType != "php" && site.SiteType != "java" && site.SiteType != "python") || site.SiteUser == "" {
					continue
				}
				if rep, err := website.InspectOrFixSitePermissions(a.Platform, site, activeEng, fix); err == nil && rep != nil {
					if rep.RootOwnedFiles > 0 && !fix {
						issues++
						fmt.Fprintf(a.Out, " [!] 网站 %s (%s) 存在 %d 个属于 root 的文件，可能导致应用进程无法写入 (可使用 --fix 或面板修复权限)\n",
							site.Name, site.RootDir, rep.RootOwnedFiles)
					} else if fix && rep.FixedCount > 0 {
						fmt.Fprintf(a.Out, " [✓] 已自动修复网站 %s 的 %d 项目录/文件归属与权限\n", site.Name, rep.FixedCount)
					}
				}
			}
		}
		_ = db.Close()
	}
	snapPath := server.PendingSnapshotFile(cfg.Paths.DataDir)
	if _, err := os.Stat(snapPath); err == nil {
		fmt.Fprintf(a.Out, " [!] 检测到待确认回滚快照 (%s)\n", snapPath)
	}

	// 5. TLS certificate validity & Disk free space
	if cfg.Server.TLSMode != "off" {
		if pemBytes, err := os.ReadFile(cfg.TLSCertPath()); err == nil {
			if block, _ := pem.Decode(pemBytes); block != nil {
				if cert, err := x509.ParseCertificate(block.Bytes); err == nil {
					daysLeft := int(time.Until(cert.NotAfter).Hours() / 24)
					if daysLeft < 7 {
						issues++
						fmt.Fprintf(a.Out, " [!] 面板 TLS 证书将在 %d 天后过期\n", daysLeft)
					} else {
						fmt.Fprintf(a.Out, " [✓] 面板 TLS 证书有效 (剩余 %d 天)\n", daysLeft)
					}
				}
			}
		} else {
			issues++
			fmt.Fprintf(a.Out, " [!] 未找到面板 TLS 证书 (%s)\n", cfg.TLSCertPath())
		}
	}

	if du, err := disk.UsageWithContext(ctx, cfg.Paths.DataDir); err == nil && du != nil {
		freeMB := du.Free / (1024 * 1024)
		if freeMB < 200 {
			issues++
			fmt.Fprintf(a.Out, " [!] 数据分区剩余空间不足: 仅剩 %d MB\n", freeMB)
		} else {
			fmt.Fprintf(a.Out, " [✓] 磁盘空间充足 (可用 %d MB)\n", freeMB)
		}
	}

	if issues == 0 {
		fmt.Fprintln(a.Out, "✔ 自检全部通过，未发现异常。")
	} else {
		fmt.Fprintf(a.Out, "⚠ 自检完成，发现 %d 项需要注意的问题。\n", issues)
	}
	return nil
}

// Backup creates a consistent panel archive (§10.6): VACUUM INTO snapshot + config.toml + keys + panel & site certs.
func (a *Actions) Backup(ctx context.Context) (string, error) {
	return a.BackupWithOptions(ctx, "", 0)
}

func (a *Actions) BackupWithOptions(ctx context.Context, password string, keepCount int) (string, error) {
	info, err := lifecycle.CreateBackup(ctx, a.ConfigPath, password, keepCount)
	if cfg, cErr := config.Load(a.ConfigPath); cErr == nil {
		if st, sErr := store.Open(cfg.DBPath()); sErr == nil {
			var sb *security.SealBox
			if mk, kErr := security.LoadOrCreateSecretKey(cfg.SecretKeyPath()); kErr == nil {
				sb, _ = security.NewSealBox(mk)
			}
			eng := notify.NewEngine(st, sb, notify.Hooks{})
			pol := eng.LoadPolicy(ctx)
			if err != nil && pol.BackupFailEnabled {
				_, _ = eng.Emit(ctx, notify.Message{
					EventKey: "backup.failed",
					Category: "backup",
					Severity: "critical",
					Title:    "定时/命令行面板备份失败",
					Body:     fmt.Sprintf("执行面板备份失败: %v", err),
				}, false)
			} else if err == nil && pol.BackupSuccessEnabled {
				_, _ = eng.Emit(ctx, notify.Message{
					EventKey: "backup.success." + info.Name,
					Category: "backup",
					Severity: "info",
					Title:    "面板备份已生成",
					Body:     fmt.Sprintf("备份归档 %s 已生成（大小 %d 字节）。", info.Name, info.Size),
				}, true)
			}
			_ = st.Close()
		}
	}
	if err != nil {
		return "", err
	}
	return info.Path, nil
}

func (a *Actions) Restore(ctx context.Context, archivePath string) error {
	return a.RestoreWithPassword(ctx, archivePath, "")
}

func (a *Actions) RestoreWithPassword(ctx context.Context, archivePath, password string) error {
	return lifecycle.RestoreBackup(ctx, a.Platform, a.ConfigPath, archivePath, password, true)
}

func (a *Actions) CheckUpdate(ctx context.Context, channel, manifestURL string) (*lifecycle.UpdateCheckResult, error) {
	cfg, err := config.Load(a.ConfigPath)
	if err != nil {
		return nil, err
	}
	return lifecycle.CheckForUpdate(ctx, manifestURL, channel, cfg.Paths.DataDir, nil)
}

func (a *Actions) UpdatePanel(ctx context.Context, channel, manifestURL string) error {
	res, err := a.CheckUpdate(ctx, channel, manifestURL)
	if err != nil {
		return err
	}
	if !res.HasUpdate {
		fmt.Fprintf(a.Out, "当前版本 v%s 已是 %s 通道最新版本。\n", res.CurrentVersion, res.Channel)
		return nil
	}
	if res.Asset.URL == "" || res.Asset.SHA256 == "" {
		return fmt.Errorf("未找到适配当前架构 (%s) 的更新包", res.PlatformKey)
	}
	spec := lifecycle.UpgradeSpec{
		ConfigPath:     a.ConfigPath,
		TargetVersion:  res.LatestVersion,
		DownloadURL:    res.Asset.URL,
		ExpectedSHA256: res.Asset.SHA256,
		Minisig:        res.Asset.Minisig,
		Actor:          "root(cli)",
	}
	return lifecycle.ExecuteUpgrade(ctx, a.Platform, spec, lifecycle.UpgradeHooks{})
}

func (a *Actions) RollbackPanel(ctx context.Context) (*lifecycle.RollbackMetadata, error) {
	return lifecycle.RollbackPreviousVersion(ctx, a.Platform, a.ConfigPath, "root(cli)", lifecycle.UpgradeHooks{})
}

// Uninstall removes panel service and binary; preserves /var/lib/zeropanel unless purge is true (§10.7).
func (a *Actions) Uninstall(purge bool) error {
	return a.UninstallWithOptions(context.Background(), purge, lifecycle.CronCommentOut)
}

func (a *Actions) UninstallWithOptions(ctx context.Context, purge bool, cronMode lifecycle.CronCleanMode) error {
	return a.UninstallWithFullOptions(ctx, lifecycle.UninstallOptions{
		ConfigPath: a.ConfigPath,
		Purge:      purge,
		CronMode:   cronMode,
	})
}

func (a *Actions) UninstallWithFullOptions(ctx context.Context, opts lifecycle.UninstallOptions) error {
	if opts.ConfigPath == "" {
		opts.ConfigPath = a.ConfigPath
	}
	return lifecycle.UninstallPanel(ctx, a.Platform, opts)
}

// PromoteToMaster switches standalone -> master and initializes the built-in Cluster CA (§15.1).
func (a *Actions) PromoteToMaster(ctx context.Context) error {
	cfg, err := config.Load(a.ConfigPath)
	if err != nil {
		return err
	}
	if _, _, _, err := node.EnsureClusterCA(cfg.ClusterCACertPath(), cfg.ClusterCAKeyPath()); err != nil {
		return err
	}
	cfg.Node.Role = "master"
	if err := cfg.Save(a.ConfigPath); err != nil {
		return err
	}
	a.tryRestartIfRunning(ctx, cfg)
	return nil
}

// DefaultInstallScriptURL is the canonical POSIX installer URL used for bare-metal one-click Agent onboarding.
const DefaultInstallScriptURL = "https://raw.githubusercontent.com/NotPeppa/ZeroPanel/main/scripts/install.sh"

// ResolveInstallScriptURL returns customURL if non-empty, falling back to ZP_INSTALL_SCRIPT_URL or DefaultInstallScriptURL.
func ResolveInstallScriptURL(customURL string) string {
	if u := strings.TrimSpace(customURL); u != "" {
		return u
	}
	if env := strings.TrimSpace(os.Getenv("ZP_INSTALL_SCRIPT_URL")); env != "" {
		return env
	}
	return DefaultInstallScriptURL
}

// CreateJoinTokenCLI generates a 15m single-use enrollment token from CLI (§15.2) and prints both bare-metal & existing-node commands.
func (a *Actions) CreateJoinTokenCLI(ctx context.Context, note string) (string, error) {
	cfg, err := config.Load(a.ConfigPath)
	if err != nil {
		return "", err
	}
	if cfg.Node.Role != "master" {
		if err := a.PromoteToMaster(ctx); err != nil {
			return "", err
		}
		cfg, _ = config.Load(a.ConfigPath)
	}
	plainToken, err := security.RandomToken(24)
	if err != nil {
		return "", err
	}
	db, err := store.Open(cfg.DBPath())
	if err != nil {
		return "", err
	}
	defer db.Close()
	if err := db.CreateJoinToken(ctx, security.SHA256Hex(plainToken), note, "root(cli)", time.Now().UTC().Add(15*time.Minute)); err != nil {
		return "", err
	}
	mURL := cfg.OriginURL("")
	tlsFlag := ""
	if cfg.Server.TLSMode == "self-signed" {
		if fp, fpErr := node.CertFileSHA256Fingerprint(cfg.TLSCertPath()); fpErr == nil && fp != "" {
			tlsFlag = " --fingerprint " + fp
		} else {
			tlsFlag = " --insecure"
		}
	}
	scriptURL := ResolveInstallScriptURL("")
	installJoinCmd := fmt.Sprintf("curl -fsSL %s | sudo sh -s -- join %s --token %s%s", scriptURL, mURL, plainToken, tlsFlag)
	joinCmd := fmt.Sprintf("sudo zp node join %s --token %s%s", mURL, plainToken, tlsFlag)
	return fmt.Sprintf(
		"# 方式一：全新裸机一键下载安装并直接以 Agent 接入（推荐，无需预先安装面板）：\n%s\n\n# 方式二：已安装 ZeroPanel 的服务器直接接入：\n%s",
		installJoinCmd,
		joinCmd,
	), nil
}

// NodeJoinOptions configures bare-metal or existing-node enrollment into a Master cluster.
type NodeJoinOptions struct {
	MasterURL             string
	Token                 string
	InsecureTLS           bool
	MasterCertFingerprint string
	DataDir               string
	LogDir                string
	RunDir                string
	DevMode               bool
	HTTPClient            *http.Client
}

// NodeJoin enrolls this server as an Agent of masterURL (§15.2), auto-bootstrapping bare-metal servers if needed.
func (a *Actions) NodeJoin(ctx context.Context, masterURL, token string, insecureTLS bool) (*node.EnrollResponse, error) {
	return a.NodeJoinWithOptions(ctx, NodeJoinOptions{
		MasterURL:   masterURL,
		Token:       token,
		InsecureTLS: insecureTLS,
	})
}

// NodeJoinWithOptions bootstraps bare-metal directories/keys/DB if missing, enrolls CSR with Master, syncs permissions, and installs/restarts the daemon.
func (a *Actions) NodeJoinWithOptions(ctx context.Context, opts NodeJoinOptions) (*node.EnrollResponse, error) {
	cfgPath := config.ResolvePath(a.ConfigPath)
	_, gwGID, isRoot, err := a.ensureAgentBootstrap(ctx, cfgPath, opts)
	if err != nil {
		return nil, err
	}

	fmt.Fprintf(a.Out, "==> [2/3] 正在向主控节点 (%s) 提交 CSR 并签发集群 mTLS 证书...\n", opts.MasterURL)
	res, err := node.JoinMasterWithFingerprint(ctx, cfgPath, opts.MasterURL, opts.Token, opts.InsecureTLS, opts.MasterCertFingerprint, a.Platform, opts.HTTPClient)
	if err != nil {
		return nil, err
	}

	cfg, err := config.Load(cfgPath)
	if err != nil {
		return nil, err
	}

	if isRoot {
		_ = os.Chown(filepath.Dir(cfgPath), 0, gwGID)
		_ = os.Chmod(filepath.Dir(cfgPath), 0o750)
		_ = os.Chown(cfgPath, 0, gwGID)
		_ = os.Chmod(cfgPath, 0o640)
		_ = os.Chown(cfg.TLSDir(), 0, gwGID)
		_ = os.Chmod(cfg.TLSDir(), 0o750)
		_ = os.Chown(cfg.TLSCertPath(), 0, gwGID)
		_ = os.Chown(cfg.TLSKeyPath(), 0, gwGID)
		_ = os.Chmod(cfg.TLSKeyPath(), 0o640)
		_ = os.Chown(cfg.AgentCertPath(), 0, gwGID)
		_ = os.Chown(cfg.AgentKeyPath(), 0, gwGID)
		_ = os.Chmod(cfg.AgentKeyPath(), 0o640)
		_ = os.Chown(cfg.MasterCACertPath(), 0, gwGID)
	}

	if isRoot && a.Platform.Service().Name() != "none" {
		tryEnableSystemNTP(ctx)
		fmt.Fprintf(a.Out, "==> [3/3] 正在注册并启动 %s 受控守护服务 (反向隧道模式，不监听公网端口)...\n", a.Platform.Service().Name())
		exe, exeErr := os.Executable()
		if exeErr != nil || exe == "" {
			exe = "/usr/local/bin/zp"
		}
		args := []string{"serve"}
		if cfgPath != config.DefaultConfigPath {
			args = append(args, "--config", cfgPath)
		}
		spec := system.ServiceSpec{
			Name:        ServiceName,
			Description: "ZeroPanel",
			Binary:      exe,
			Args:        args,
			LogPath:     filepath.Join(cfg.Paths.LogDir, "stdout.log"),
		}
		if err := a.Platform.Service().Install(spec); err != nil {
			return nil, fmt.Errorf("注册系统服务失败: %w", err)
		}
		_ = a.Platform.Service().Enable(ServiceName)
		if err := a.Platform.Service().Restart(ServiceName); err != nil {
			return nil, fmt.Errorf("启动系统服务失败: %w", err)
		}

		cliAfter := ipc.NewClient(cfg.CoreSocketPath())
		deadline := time.Now().Add(10 * time.Second)
		for time.Now().Before(deadline) {
			if _, err := cliAfter.Health(ctx); err == nil {
				break
			}
			time.Sleep(250 * time.Millisecond)
		}
	} else {
		a.tryRestartIfRunning(ctx, cfg)
		fmt.Fprintln(a.Out, "==> [3/3] 受控节点证书与配置已写入完成。")
	}

	fmt.Fprintln(a.Out, "========================================================")
	fmt.Fprintln(a.Out, "  ZeroPanel 受控节点 (Agent) 接入成功！")
	fmt.Fprintf(a.Out, "  节点 ID    : %s\n", res.NodeID)
	fmt.Fprintf(a.Out, "  主控地址   : %s\n", cfg.Node.MasterURL)
	fmt.Fprintln(a.Out, "  运行模式   : Agent 反向隧道 (已关闭本机公网 Web 监听，无需开放入站端口)")
	fmt.Fprintln(a.Out, "  脱离集群   : sudo zp node leave")
	fmt.Fprintln(a.Out, "========================================================")

	return res, nil
}

// NodeLeave detaches an Agent node and restores standalone role (§15.4).
func (a *Actions) NodeLeave(ctx context.Context) error {
	if err := node.LeaveMaster(a.ConfigPath); err != nil {
		return err
	}
	if cfg, err := config.Load(a.ConfigPath); err == nil {
		a.tryRestartIfRunning(ctx, cfg)
	}
	return nil
}

func (a *Actions) tryRestartIfRunning(ctx context.Context, cfg *config.Config) {
	cli := ipc.NewClient(cfg.CoreSocketPath())
	if _, err := cli.Health(ctx); err == nil && a.Platform.Service().Name() != "none" {
		_ = a.Platform.Service().Restart(ServiceName)
	}
}

func checkPortAvailable(host string, port int) error {
	addr := net.JoinHostPort(host, fmt.Sprintf("%d", port))
	ln, err := net.Listen("tcp", addr)
	if err != nil {
		return err
	}
	return ln.Close()
}

// tryEnableSystemNTP best-effort enables OS NTP synchronization on systemd hosts when timedatectl is present.
func tryEnableSystemNTP(parentCtx context.Context) {
	bin, err := osexec.LookPath("timedatectl")
	if err != nil || bin == "" {
		return
	}
	ctx, cancel := context.WithTimeout(parentCtx, 3*time.Second)
	defer cancel()
	_ = osexec.CommandContext(ctx, bin, "set-ntp", "true").Run()
}
