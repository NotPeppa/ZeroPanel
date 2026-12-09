package cli

import (
	"bufio"
	"context"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"time"

	"golang.org/x/term"

	"github.com/NotPeppa/ZeroPanel/internal/app"
	"github.com/NotPeppa/ZeroPanel/internal/config"
	"github.com/NotPeppa/ZeroPanel/internal/ipc"
	"github.com/NotPeppa/ZeroPanel/internal/security"
	"github.com/NotPeppa/ZeroPanel/internal/store"
	"github.com/NotPeppa/ZeroPanel/internal/system"
)

type SetupOptions struct {
	ConfigPath  string
	Port        int
	Entry       string
	AdminUser   string
	AdminPass   string
	DataDir     string
	LogDir      string
	RunDir      string
	AssumeYes   bool      // -y / --yes: skip interactive prompts and apply defaults/flags directly
	Interactive bool      // Enable interactive prompt wizard when TTY is available and !AssumeYes
	PromptIn    io.Reader // Input reader for interactive prompts (e.g. /dev/tty or test buffer)
	DevMode     bool      // Allows non-root / non-Linux local setup for testing and development
}

type SetupResult struct {
	ConfigPath     string
	AccessURL      string
	AdminUsername  string
	AdminPassword  string // Non-empty when auto-generated; masked in summary if custom-typed interactively
	CustomPassword bool
	Port           int
	Entry          string
	ServiceActive  bool
}

// RunSetup executes `zp setup` (§10.4): interactive/flag config, platform check, user/dirs/keys/DB init, TLS, firewall/SELinux, and service registration.
func (a *Actions) RunSetup(ctx context.Context, opts SetupOptions) (*SetupResult, error) {
	info := a.Platform.Info()
	if !opts.DevMode {
		if os.Geteuid() != 0 {
			return nil, errors.New("zp setup 必须以 root 身份运行 (或本地开发附加 --dev)")
		}
		if !info.Supported {
			return nil, fmt.Errorf("当前系统不受支持: %s", info.UnsupportedReason)
		}
	}

	cfgPath := config.ResolvePath(opts.ConfigPath)
	if cfgPath == "" {
		cfgPath = a.ConfigPath
	}

	var cfg *config.Config
	hadExistingCfg := false
	if existing, err := config.Load(cfgPath); err == nil {
		cfg = existing
		hadExistingCfg = true
	} else {
		def, err := config.Default()
		if err != nil {
			return nil, err
		}
		cfg = def
	}

	// Apply explicit overrides from flags or environment before optional interactive prompts
	explicitPort := opts.Port > 0
	if opts.Port > 0 {
		cfg.Server.Port = opts.Port
	} else if envPort := os.Getenv("ZP_PORT"); envPort != "" {
		if p, err := strconv.Atoi(envPort); err == nil && p > 0 && p <= 65535 {
			cfg.Server.Port = p
			explicitPort = true
		}
	}
	if opts.Entry != "" {
		cfg.Server.Entry = config.NormalizeEntry(opts.Entry)
	}
	if opts.DataDir != "" {
		cfg.Paths.DataDir = opts.DataDir
	}
	if opts.LogDir != "" {
		cfg.Paths.LogDir = opts.LogDir
	}
	if opts.RunDir != "" {
		cfg.Paths.RunDir = opts.RunDir
	}

	cli := ipc.NewClient(cfg.CoreSocketPath())
	_, panelAlreadyRunning := cli.Health(ctx)

	// Determine whether an admin user already exists (e.g. re-running setup on an existing installation)
	hasExistingAdmin := false
	if _, statErr := os.Stat(cfg.DBPath()); statErr == nil {
		if existingDB, oErr := store.Open(cfg.DBPath()); oErr == nil {
			if cnt, cErr := existingDB.CountUsers(ctx); cErr == nil && cnt > 0 {
				hasExistingAdmin = true
			}
			_ = existingDB.Close()
		}
	}

	adminUser := strings.TrimSpace(opts.AdminUser)
	customTypedPassword := false

	// Optional interactive wizard when attached to a terminal and `-y / --yes` was not passed
	if opts.Interactive && !opts.AssumeYes && opts.PromptIn != nil {
		var err error
		adminUser, opts.AdminPass, customTypedPassword, err = a.runInteractiveWizard(
			cfg,
			opts,
			explicitPort,
			hadExistingCfg,
			hasExistingAdmin,
			panelAlreadyRunning == nil,
		)
		if err != nil {
			return nil, err
		}
	}

	if adminUser != "" {
		if err := security.ValidateAdminUsername(adminUser); err != nil {
			return nil, err
		}
	}

	// Verify target port is free unless zeropanel itself is already running on it
	if panelAlreadyRunning != nil {
		if err := checkPortAvailable(cfg.EffectiveListen(), cfg.Server.Port); err != nil {
			return nil, fmt.Errorf("端口 %d 已被其他程序占用，请使用 --port <端口> 指定其他端口: %w", cfg.Server.Port, err)
		}
	}

	fmt.Fprintln(a.Out, "==> [1/4] 正在创建权限隔离账户与数据目录...")

	// 1. Ensure system user `zeropanel` when running as root on Linux
	var gwGID int
	isRoot := os.Geteuid() == 0 && !opts.DevMode
	if isRoot {
		u, err := a.Platform.Users().EnsureSystemUser(app.GatewaySystemUser)
		if err != nil {
			return nil, fmt.Errorf("创建系统用户 %s 失败: %w", app.GatewaySystemUser, err)
		}
		gwGID = u.GID
	}

	// 2. Create directories, keys, config, TLS cert, and SQLite DB
	if err := os.MkdirAll(cfg.Paths.DataDir, 0o711); err != nil {
		return nil, err
	}
	_ = os.Chmod(cfg.Paths.DataDir, 0o711)
	for _, sub := range []string{"backups", "certs", "recipes", "bin"} {
		if err := os.MkdirAll(filepath.Join(cfg.Paths.DataDir, sub), 0o700); err != nil {
			return nil, err
		}
	}
	if err := os.MkdirAll(cfg.TLSDir(), 0o750); err != nil {
		return nil, err
	}
	if err := os.MkdirAll(cfg.Paths.LogDir, 0o750); err != nil {
		return nil, err
	}
	if err := os.MkdirAll(cfg.Paths.RunDir, 0o751); err != nil {
		return nil, err
	}

	if err := cfg.Validate(); err != nil {
		return nil, err
	}
	if err := cfg.Save(cfgPath); err != nil {
		return nil, err
	}

	fmt.Fprintln(a.Out, "==> [2/4] 正在生成主密钥、自签 HTTPS 证书与初始化数据库...")

	if _, err := security.LoadOrCreateSecretKey(cfg.SecretKeyPath()); err != nil {
		return nil, err
	}
	if _, err := security.LoadOrCreateIdentityKey(cfg.IdentityKeyPath()); err != nil {
		return nil, err
	}
	if cfg.Server.TLSMode == "self-signed" {
		if err := security.EnsureSelfSignedCert(cfg.TLSCertPath(), cfg.TLSKeyPath(), cfg.Server.Domain); err != nil {
			return nil, err
		}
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
	}

	db, err := store.Open(cfg.DBPath())
	if err != nil {
		return nil, err
	}
	defer db.Close()

	// Initialize default repo_policy = all (§8.1.1)
	if _, err := db.GetSetting(ctx, "repo_policy"); errors.Is(err, store.ErrNotFound) {
		_ = db.SetSetting(ctx, "repo_policy", "all")
	}

	var plainPass string
	count, err := db.CountUsers(ctx)
	if err != nil {
		return nil, err
	}
	if count == 0 {
		if adminUser == "" {
			adminUser, err = security.GenerateUsername(6)
			if err != nil {
				return nil, err
			}
		}
		plainPass = opts.AdminPass
		if plainPass == "" {
			plainPass, err = security.GeneratePassword(16)
			if err != nil {
				return nil, err
			}
		} else if len(plainPass) < 8 {
			return nil, errors.New("管理员密码长度至少为 8 位")
		}
		hash, err := security.HashPassword(plainPass)
		if err != nil {
			return nil, err
		}
		if _, err := db.CreateUser(ctx, adminUser, hash); err != nil {
			return nil, err
		}
		_ = db.WriteAudit(ctx, "system(setup)", "127.0.0.1", "setup.init_admin", adminUser, "success", "")
	} else if existingAdmin, err := db.GetPrimaryAdmin(ctx); err == nil {
		if adminUser != "" && adminUser != existingAdmin.Username {
			if err := db.UpdateUsername(ctx, existingAdmin.ID, adminUser); err != nil {
				return nil, err
			}
		} else {
			adminUser = existingAdmin.Username
		}
		if opts.AdminPass != "" {
			if len(opts.AdminPass) < 8 {
				return nil, errors.New("管理员密码长度至少为 8 位")
			}
			hash, err := security.HashPassword(opts.AdminPass)
			if err != nil {
				return nil, err
			}
			if err := db.UpdateUserPassword(ctx, existingAdmin.ID, hash); err != nil {
				return nil, err
			}
			plainPass = opts.AdminPass
		}
	}

	// 3. Firewall & SELinux port allowance
	if isRoot {
		fmt.Fprintf(a.Out, "==> [3/4] 正在放行防火墙与 SELinux 端口 (%d/tcp)...\n", cfg.Server.Port)
		_ = a.Platform.Firewall().AllowPort(cfg.Server.Port, "tcp")
		if a.Platform.MAC().Enforcing() {
			_ = a.Platform.MAC().AllowHTTPPort(cfg.Server.Port)
		}
	} else {
		fmt.Fprintln(a.Out, "==> [3/4] 开发模式跳过系统防火墙与 SELinux 变更...")
	}

	// 4. Register & start systemd / OpenRC service when init system is available
	serviceActive := false
	if isRoot && a.Platform.Service().Name() != "none" {
		tryEnableSystemNTP(ctx)
		fmt.Fprintf(a.Out, "==> [4/4] 正在注册并启动 %s 系统守护服务...\n", a.Platform.Service().Name())
		exe, err := os.Executable()
		if err != nil || exe == "" {
			exe = "/usr/local/bin/zp"
		}
		if exe == "/usr/local/bin/zp" {
			if _, statErr := os.Lstat("/usr/bin/zp"); os.IsNotExist(statErr) {
				_ = os.Symlink("/usr/local/bin/zp", "/usr/bin/zp")
			}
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

		// Poll core.sock health up to 10s
		cliAfter := ipc.NewClient(cfg.CoreSocketPath())
		deadline := time.Now().Add(10 * time.Second)
		for time.Now().Before(deadline) {
			if _, err := cliAfter.Health(ctx); err == nil {
				serviceActive = true
				break
			}
			time.Sleep(250 * time.Millisecond)
		}
	} else {
		fmt.Fprintln(a.Out, "==> [4/4] 本地配置准备完成。")
	}

	displayPass := plainPass
	if customTypedPassword {
		displayPass = ""
	}

	res := &SetupResult{
		ConfigPath:     cfgPath,
		AccessURL:      cfg.AccessURL(""),
		AdminUsername:  adminUser,
		AdminPassword:  displayPass,
		CustomPassword: customTypedPassword,
		Port:           cfg.Server.Port,
		Entry:          cfg.Server.Entry,
		ServiceActive:  serviceActive,
	}
	PrintSetupSummary(a.Out, res, opts.DevMode)
	return res, nil
}

// ensureAgentBootstrap prepares system user, directories, keys, fallback cert, and SQLite DB on a bare-metal machine
// when `zp node join` runs without a prior `zp setup` (without opening any inbound firewall ports).
func (a *Actions) ensureAgentBootstrap(ctx context.Context, cfgPath string, opts NodeJoinOptions) (*config.Config, int, bool, error) {
	info := a.Platform.Info()
	if !opts.DevMode {
		if os.Geteuid() != 0 {
			return nil, 0, false, errors.New("zp node join 必须以 root 身份运行 (或本地开发附加 --dev)")
		}
		if !info.Supported {
			return nil, 0, false, fmt.Errorf("当前系统不受支持: %s", info.UnsupportedReason)
		}
	}

	var cfg *config.Config
	freshBootstrap := false
	if existing, err := config.Load(cfgPath); err == nil {
		cfg = existing
	} else {
		def, err := config.Default()
		if err != nil {
			return nil, 0, false, err
		}
		cfg = def
		freshBootstrap = true
	}

	if opts.DataDir != "" {
		cfg.Paths.DataDir = opts.DataDir
	}
	if opts.LogDir != "" {
		cfg.Paths.LogDir = opts.LogDir
	}
	if opts.RunDir != "" {
		cfg.Paths.RunDir = opts.RunDir
	}

	var gwGID int
	isRoot := os.Geteuid() == 0 && !opts.DevMode
	if isRoot {
		u, err := a.Platform.Users().EnsureSystemUser(app.GatewaySystemUser)
		if err != nil {
			return nil, 0, false, fmt.Errorf("创建系统用户 %s 失败: %w", app.GatewaySystemUser, err)
		}
		gwGID = u.GID
	}

	if freshBootstrap {
		fmt.Fprintln(a.Out, "==> [1/3] 检测到全新裸机环境，正在初始化权限隔离账户与受控端目录...")
	}

	if err := os.MkdirAll(cfg.Paths.DataDir, 0o711); err != nil {
		return nil, 0, false, err
	}
	_ = os.Chmod(cfg.Paths.DataDir, 0o711)
	for _, sub := range []string{"backups", "certs", "recipes", "bin"} {
		if err := os.MkdirAll(filepath.Join(cfg.Paths.DataDir, sub), 0o700); err != nil {
			return nil, 0, false, err
		}
	}
	if err := os.MkdirAll(cfg.TLSDir(), 0o750); err != nil {
		return nil, 0, false, err
	}
	if err := os.MkdirAll(cfg.Paths.LogDir, 0o750); err != nil {
		return nil, 0, false, err
	}
	if err := os.MkdirAll(cfg.Paths.RunDir, 0o751); err != nil {
		return nil, 0, false, err
	}

	if err := cfg.Validate(); err != nil {
		return nil, 0, false, err
	}
	if err := cfg.Save(cfgPath); err != nil {
		return nil, 0, false, err
	}

	if _, err := security.LoadOrCreateSecretKey(cfg.SecretKeyPath()); err != nil {
		return nil, 0, false, err
	}
	if _, err := security.LoadOrCreateIdentityKey(cfg.IdentityKeyPath()); err != nil {
		return nil, 0, false, err
	}
	if cfg.Server.TLSMode == "self-signed" {
		if err := security.EnsureSelfSignedCert(cfg.TLSCertPath(), cfg.TLSKeyPath(), cfg.Server.Domain); err != nil {
			return nil, 0, false, err
		}
	}

	db, err := store.Open(cfg.DBPath())
	if err != nil {
		return nil, 0, false, err
	}
	defer db.Close()

	if _, err := db.GetSetting(ctx, "repo_policy"); errors.Is(err, store.ErrNotFound) {
		_ = db.SetSetting(ctx, "repo_policy", "all")
	}
	if cnt, err := db.CountUsers(ctx); err == nil && cnt == 0 {
		uName, uErr := security.GenerateUsername(6)
		pw, pErr := security.GeneratePassword(16)
		if uErr == nil && pErr == nil {
			if hash, hErr := security.HashPassword(pw); hErr == nil {
				_, _ = db.CreateUser(ctx, uName, hash)
				_ = db.WriteAudit(ctx, "system(agent-join)", "127.0.0.1", "agent.bootstrap_init", uName, "success", "")
			}
		}
	}

	return cfg, gwGID, isRoot, nil
}

func (a *Actions) runInteractiveWizard(
	cfg *config.Config,
	opts SetupOptions,
	explicitPort bool,
	hadExistingCfg bool,
	hasExistingAdmin bool,
	panelRunning bool,
) (chosenUser string, chosenPass string, customTypedPass bool, err error) {
	reader := bufio.NewReader(opts.PromptIn)
	readLine := func(prompt string) (string, error) {
		fmt.Fprint(a.Out, prompt)
		line, rErr := reader.ReadString('\n')
		if rErr != nil && !errors.Is(rErr, io.EOF) {
			return "", rErr
		}
		return strings.TrimSpace(line), nil
	}

	fmt.Fprintln(a.Out, "")
	fmt.Fprintln(a.Out, "=======================================================")
	fmt.Fprintln(a.Out, " ZeroPanel 安装配置向导 (直接按回车即采用括号内默认值)")
	fmt.Fprintln(a.Out, "=======================================================")

	// 1. Data directory (only when not explicitly set and no existing installation)
	if opts.DataDir == "" && !hadExistingCfg {
		for {
			val, rErr := readLine(fmt.Sprintf(" 1. 数据存储目录 [默认 %s]: ", cfg.Paths.DataDir))
			if rErr != nil {
				return "", "", false, rErr
			}
			if val == "" {
				break
			}
			if !filepath.IsAbs(val) {
				fmt.Fprintln(a.Out, "    ! 请输入以 / 开头的绝对目录路径")
				continue
			}
			cfg.Paths.DataDir = filepath.Clean(val)
			break
		}
	}

	// 2. Listen port
	if !explicitPort {
		for {
			val, rErr := readLine(fmt.Sprintf(" 2. 面板监听端口 (1-65535) [默认 %d]: ", cfg.Server.Port))
			if rErr != nil {
				return "", "", false, rErr
			}
			targetPort := cfg.Server.Port
			if val != "" {
				p, pErr := strconv.Atoi(val)
				if pErr != nil || p < 1 || p > 65535 {
					fmt.Fprintln(a.Out, "    ! 端口号必须是 1–65535 之间的整数")
					continue
				}
				targetPort = p
			}
			if !panelRunning {
				if err := checkPortAvailable(cfg.EffectiveListen(), targetPort); err != nil {
					fmt.Fprintf(a.Out, "    ! 端口 %d 已被占用，请更换其他端口\n", targetPort)
					continue
				}
			}
			cfg.Server.Port = targetPort
			break
		}
	}

	// 3. Safety entry path
	if opts.Entry == "" {
		for {
			val, rErr := readLine(fmt.Sprintf(" 3. 安全访问入口 (至少 6 位字母数字) [默认 %s]: ", cfg.Server.Entry))
			if rErr != nil {
				return "", "", false, rErr
			}
			if val == "" {
				break
			}
			norm := config.NormalizeEntry(val)
			prev := cfg.Server.Entry
			cfg.Server.Entry = norm
			if vErr := cfg.Validate(); vErr != nil {
				cfg.Server.Entry = prev
				fmt.Fprintf(a.Out, "    ! %v\n", vErr)
				continue
			}
			break
		}
	}

	chosenUser = strings.TrimSpace(opts.AdminUser)
	chosenPass = opts.AdminPass

	// 4. Initial admin username & password (when creating initial admin or explicitly requested)
	if !hasExistingAdmin {
		if chosenUser == "" {
			defUser, gErr := security.GenerateUsername(6)
			if gErr != nil {
				return "", "", false, gErr
			}
			for {
				val, rErr := readLine(fmt.Sprintf(" 4. 管理员用户名 (3-32 位) [默认 %s]: ", defUser))
				if rErr != nil {
					return "", "", false, rErr
				}
				if val == "" {
					chosenUser = defUser
					break
				}
				if vErr := security.ValidateAdminUsername(val); vErr != nil {
					fmt.Fprintf(a.Out, "    ! %v\n", vErr)
					continue
				}
				chosenUser = val
				break
			}
		}

		if chosenPass == "" {
			for {
				fmt.Fprint(a.Out, " 5. 管理员密码 [直接回车自动生成 16 位随机强密码]: ")
				var pwInput string
				if ttyFile, ok := opts.PromptIn.(*os.File); ok && term.IsTerminal(int(ttyFile.Fd())) {
					rawPW, pErr := term.ReadPassword(int(ttyFile.Fd()))
					fmt.Fprintln(a.Out, "")
					if pErr != nil {
						return "", "", false, pErr
					}
					pwInput = strings.TrimSpace(string(rawPW))
				} else {
					line, rErr := reader.ReadString('\n')
					if rErr != nil && !errors.Is(rErr, io.EOF) {
						return "", "", false, rErr
					}
					pwInput = strings.TrimSpace(line)
				}
				if pwInput == "" {
					break
				}
				if len(pwInput) < 8 {
					fmt.Fprintln(a.Out, "    ! 自定义密码长度至少需要 8 位，请重新输入（或直接回车自动生成）")
					continue
				}
				chosenPass = pwInput
				customTypedPass = true
				break
			}
		}
	}

	fmt.Fprintln(a.Out, "-------------------------------------------------------")
	return chosenUser, chosenPass, customTypedPass, nil
}

func PrintSetupSummary(w io.Writer, res *SetupResult, devMode bool) {
	fmt.Fprintln(w, "")
	fmt.Fprintln(w, "=======================================================")
	fmt.Fprintln(w, " ✔ ZeroPanel 初始化完成！")
	fmt.Fprintln(w, "=======================================================")
	fmt.Fprintf(w, " 面板地址:   %s\n", res.AccessURL)
	fmt.Fprintf(w, " 安全入口:   %s\n", res.Entry)
	fmt.Fprintf(w, " 管理员账号: %s\n", res.AdminUsername)
	if res.CustomPassword {
		fmt.Fprintln(w, " 初始密码:   (已设置为您输入的自定义密码)")
	} else if res.AdminPassword != "" {
		fmt.Fprintf(w, " 初始密码:   %s\n", res.AdminPassword)
	} else {
		fmt.Fprintln(w, " 初始密码:   (保留已有密码，忘记可通过 zp 菜单重置)")
	}
	fmt.Fprintf(w, " 配置文件:   %s\n", res.ConfigPath)
	fmt.Fprintln(w, "-------------------------------------------------------")
	if devMode {
		fmt.Fprintf(w, " 开发模式启动: zp serve --config %s\n", res.ConfigPath)
	} else {
		fmt.Fprintln(w, " 提示: 终端输入 sudo zp 可随时调出数字管理/救援菜单")
	}
	fmt.Fprintln(w, "=======================================================")
}
