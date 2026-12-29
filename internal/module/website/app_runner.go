//go:build unix

package website

import (
	"context"
	"fmt"
	"io"
	"os"
	osExec "os/exec"
	osuser "os/user"
	osexec "os/exec"
	"path/filepath"
	"regexp"
	"strconv"
	"strings"
	"syscall"
	"time"

	"github.com/NotPeppa/ZeroPanel/internal/config"
	"github.com/NotPeppa/ZeroPanel/internal/security"
	"github.com/NotPeppa/ZeroPanel/internal/store"
	"github.com/NotPeppa/ZeroPanel/internal/system"
	sysExec "github.com/NotPeppa/ZeroPanel/internal/system/exec"
	"github.com/NotPeppa/ZeroPanel/internal/system/svc"
)

var (
	envLineRe           = regexp.MustCompile(`^[A-Za-z_][A-Za-z0-9_]{0,63}=[^\r\n\x00]*$`)
	pythonModuleEntryRe = regexp.MustCompile(`^[A-Za-z0-9_][A-Za-z0-9_./:-]{0,127}$`)
	pipPackageSpecRe    = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9._-]{0,100}(\[[A-Za-z0-9._,-]{1,64}\])?([=<>!~]{1,2}[A-Za-z0-9.*_+,-]{1,64}(,[=<>!~]{1,2}[A-Za-z0-9.*_+,-]{1,64})*)?$`)
	aptPythonVenvPkgRe  = regexp.MustCompile(`\bpython3(?:\.\d+)?-venv\b`)
	pythonMajorMinorRe  = regexp.MustCompile(`^3\.\d+$`)
	unsafeArgChars      = ";|&$`><(){}\\'\"\r\n\x00"
)

type JavaRuntimeOption struct {
	Version   string `json:"version"` // "21" | "17" | "11" | "8" | "system"
	Label     string `json:"label"`
	Binary    string `json:"binary"`
	Installed bool   `json:"installed"`
	AppID     string `json:"app_id,omitempty"`
}

type PythonRuntimeStatus struct {
	Installed bool   `json:"installed"`
	Binary    string `json:"binary"`
	AppID     string `json:"app_id"`
}

func ServiceUnitName(siteID int64) string {
	return fmt.Sprintf("zp-app-%d", siteID)
}

func AppServicesStateDir(cfg *config.Config) string {
	return filepath.Join(cfg.Paths.DataDir, "site-apps")
}

func AppEnvFilePath(cfg *config.Config, siteID int64) string {
	if os.Geteuid() == 0 {
		return filepath.Join("/etc/default", fmt.Sprintf("zp-app-%d", siteID))
	}
	return filepath.Join(AppServicesStateDir(cfg), fmt.Sprintf("zp-app-%d.env", siteID))
}

func AppPreviewUnitPath(cfg *config.Config, siteID int64) string {
	return filepath.Join(AppServicesStateDir(cfg), fmt.Sprintf("zp-app-%d.service", siteID))
}

func AppLogPath(cfg *config.Config, siteID int64) string {
	if os.Geteuid() == 0 {
		return filepath.Join("/var/log/zp-apps", fmt.Sprintf("site-%d.log", siteID))
	}
	return filepath.Join(cfg.Paths.LogDir, "sites", fmt.Sprintf("site-%d.log", siteID))
}

func DetectJavaRuntimes(ctx context.Context, st *store.Store) []JavaRuntimeOption {
	appInstalled := make(map[string]bool)
	if st != nil {
		if apps, err := st.ListApps(ctx); err == nil {
			for _, a := range apps {
				if a.Status == "installed" || a.Status == "running" {
					appInstalled[a.ID] = true
				}
			}
		}
	}

	specs := []struct {
		ver   string
		label string
		appID string
	}{
		{"21", "OpenJDK 21 LTS (推荐 / Spring Boot 3.x)", "openjdk-21"},
		{"17", "OpenJDK 17 LTS (Spring Boot 3.x / 主流生产)", "openjdk-17"},
		{"11", "OpenJDK 11 LTS", ""},
		{"8", "OpenJDK 8 LTS (传统 Spring Boot 2.x / 老项目)", "openjdk-8"},
		{"system", "系统默认 Java (/usr/bin/java)", ""},
	}

	out := make([]JavaRuntimeOption, 0, len(specs))
	for _, s := range specs {
		bin, found := probeJavaBinary(s.ver)
		if s.appID != "" && appInstalled[s.appID] {
			found = true
		}
		out = append(out, JavaRuntimeOption{
			Version:   s.ver,
			Label:     s.label,
			Binary:    bin,
			Installed: found,
			AppID:     s.appID,
		})
	}
	return out
}

func DetectPythonRuntime(ctx context.Context, st *store.Store) PythonRuntimeStatus {
	res := PythonRuntimeStatus{
		Binary: "/usr/bin/python3",
		AppID:  "python3",
	}
	if p, err := osExec.LookPath("python3"); err == nil && p != "" {
		res.Binary = p
		res.Installed = true
	} else if _, err := os.Stat("/usr/bin/python3"); err == nil {
		res.Installed = true
	}
	if st != nil {
		if app, err := st.GetApp(ctx, "python3"); err == nil && app != nil {
			res.Installed = true
		}
	}
	return res
}

func probeJavaBinary(version string) (string, bool) {
	ver := strings.ToLower(strings.TrimSpace(version))
	if ver == "" || ver == "system" {
		if p, err := osExec.LookPath("java"); err == nil && p != "" {
			return p, true
		}
		return "/usr/bin/java", false
	}

	candidates := []string{
		fmt.Sprintf("/usr/lib/jvm/java-%s-openjdk-amd64/bin/java", ver),
		fmt.Sprintf("/usr/lib/jvm/java-%s-openjdk-arm64/bin/java", ver),
		fmt.Sprintf("/usr/lib/jvm/java-%s-openjdk/bin/java", ver),
		fmt.Sprintf("/usr/lib/jvm/jre-%s-openjdk/bin/java", ver),
	}
	if ver == "8" {
		candidates = append(candidates,
			"/usr/lib/jvm/java-1.8.0-openjdk/bin/java",
			"/usr/lib/jvm/jre-1.8.0-openjdk/bin/java",
			"/usr/lib/jvm/java-1.8-openjdk/bin/java",
		)
	}
	for _, c := range candidates {
		if st, err := os.Stat(c); err == nil && !st.IsDir() {
			return c, true
		}
	}
	if matches, err := filepath.Glob(fmt.Sprintf("/usr/lib/jvm/*%s*/bin/java", ver)); err == nil {
		for _, m := range matches {
			if st, err := os.Stat(m); err == nil && !st.IsDir() {
				return m, true
			}
		}
	}
	return candidates[2], false
}

// ResolveJavaBinary returns the executable path for the configured JDK version, falling back to /usr/bin/java.
func ResolveJavaBinary(version string) string {
	bin, found := probeJavaBinary(version)
	if found {
		return bin
	}
	if p, err := osExec.LookPath("java"); err == nil && p != "" {
		return p
	}
	return "/usr/bin/java"
}

// ResolvePythonBinary prefers `<root_dir>/.venv/bin/python` when present, falling back to the selected base Python interpreter.
func ResolvePythonBinary(ctx context.Context, st *store.Store, rootDir, pythonRuntimeSelector string) string {
	if rootDir != "" {
		venvBin := filepath.Join(rootDir, ".venv", "bin", "python")
		if stInfo, err := os.Stat(venvBin); err == nil && !stInfo.IsDir() {
			return venvBin
		}
	}
	return ResolveSitePythonBaseBinary(ctx, st, pythonRuntimeSelector)
}

// ParseSafeAppArgs validates extra JVM/process flags and rejects any shell metacharacters (§11).
func ParseSafeAppArgs(raw string) ([]string, error) {
	trimmed := strings.TrimSpace(raw)
	if trimmed == "" {
		return nil, nil
	}
	if strings.ContainsAny(trimmed, unsafeArgChars) {
		return nil, fmt.Errorf("启动参数包含禁止的 Shell 特殊字符（无需使用引号或连接符，按空格分隔参数即可）")
	}
	fields := strings.Fields(trimmed)
	if len(fields) > 64 {
		return nil, fmt.Errorf("启动参数过多（最多允许 64 项）")
	}
	return fields, nil
}

// FormatValidatedEnv validates multiline KEY=VALUE pairs and merges safe runtime defaults.
func FormatValidatedEnv(raw string, defaults map[string]string) (string, error) {
	var userLines []string
	seen := make(map[string]bool)

	if strings.TrimSpace(raw) != "" {
		for idx, line := range strings.Split(raw, "\n") {
			clean := strings.TrimSpace(strings.TrimRight(line, "\r"))
			if clean == "" || strings.HasPrefix(clean, "#") {
				continue
			}
			if !envLineRe.MatchString(clean) {
				return "", fmt.Errorf("环境变量第 %d 行格式无效（须为 KEY=VALUE）", idx+1)
			}
			key, val, _ := strings.Cut(clean, "=")
			if strings.Contains(val, "$(") || strings.ContainsRune(val, '`') {
				return "", fmt.Errorf("环境变量第 %d 行禁止包含命令替换语法 ($(...) 或反引号)", idx+1)
			}
			upperKey := strings.ToUpper(key)
			if upperKey == "LD_PRELOAD" || upperKey == "LD_LIBRARY_PATH" {
				return "", fmt.Errorf("出于安全策略禁止设置环境变量 %s", key)
			}
			seen[key] = true
			userLines = append(userLines, clean)
		}
	}

	var out []string
	out = append(out, "# Auto-generated by ZeroPanel — DO NOT EDIT MANUALLY")
	for _, k := range []string{"PORT", "SERVER_PORT", "JAVA_HOME", "HOST", "PYTHONUNBUFFERED", "PYTHONPATH"} {
		if v, ok := defaults[k]; ok && v != "" && !seen[k] {
			out = append(out, k+"="+v)
		}
	}
	out = append(out, userLines...)
	return strings.Join(out, "\n") + "\n", nil
}

// BuildAppServiceSpec constructs a privilege-isolated systemd/OpenRC ServiceSpec and validated env file content (§9.3.2).
func BuildAppServiceSpec(plat system.Platform, cfg *config.Config, site store.Site) (system.ServiceSpec, string, error) {
	return BuildAppServiceSpecWithStore(context.Background(), plat, cfg, nil, site)
}

// BuildAppServiceSpecWithStore resolves dynamic JDK / Python runtimes from SQLite or filesystem and builds the ServiceSpec.
func BuildAppServiceSpecWithStore(ctx context.Context, plat system.Platform, cfg *config.Config, st *store.Store, site store.Site) (system.ServiceSpec, string, error) {
	if site.SiteType != "java" && site.SiteType != "python" {
		return system.ServiceSpec{}, "", fmt.Errorf("网站 #%d 类型 %q 不需要应用守护进程", site.ID, site.SiteType)
	}
	if strings.TrimSpace(site.SiteUser) == "" {
		return system.ServiceSpec{}, "", fmt.Errorf("应用网站必须绑定独立的系统运行用户")
	}
	if plat != nil {
		if err := plat.Users().ValidateSiteUser(site.SiteUser); err != nil {
			return system.ServiceSpec{}, "", err
		}
	}
	cleanRoot := filepath.Clean(strings.TrimSpace(site.RootDir))
	if !filepath.IsAbs(cleanRoot) || cleanRoot == "/" {
		return system.ServiceSpec{}, "", fmt.Errorf("无效的应用工作目录 %q", site.RootDir)
	}
	if site.AppPort < 1024 || site.AppPort > 65535 {
		return system.ServiceSpec{}, "", fmt.Errorf("应用监听端口须在 1024 ~ 65535 之间（当前: %d）", site.AppPort)
	}
	if cfg != nil && cfg.Server.Port > 0 && site.AppPort == cfg.Server.Port {
		return system.ServiceSpec{}, "", fmt.Errorf("应用监听端口 %d 不能与 ZeroPanel 面板端口相同", site.AppPort)
	}

	userArgs, err := ParseSafeAppArgs(site.AppArgs)
	if err != nil {
		return system.ServiceSpec{}, "", err
	}

	portStr := strconv.Itoa(site.AppPort)
	unitName := ServiceUnitName(site.ID)
	envPath := AppEnvFilePath(cfg, site.ID)
	logPath := AppLogPath(cfg, site.ID)

	switch site.SiteType {
	case "java":
		rawEntry := strings.TrimSpace(site.AppEntry)
		if strings.Contains(rawEntry, "..") || strings.HasPrefix(rawEntry, "/") {
			return system.ServiceSpec{}, "", fmt.Errorf("Java 应用入口须为项目目录内的相对路径，不允许包含 .. 或以 / 开头")
		}
		entryRel := strings.TrimPrefix(filepath.Clean("/"+rawEntry), "/")
		if entryRel == "" || entryRel == "." {
			entryRel = "app.jar"
		}
		if strings.ContainsAny(entryRel, " \t"+unsafeArgChars) || !strings.HasSuffix(strings.ToLower(entryRel), ".jar") {
			return system.ServiceSpec{}, "", fmt.Errorf("Java 应用入口须为相对项目目录的 .jar 文件路径（如 app.jar）")
		}
		jarFullPath := filepath.Join(cleanRoot, entryRel)
		if !strings.HasPrefix(jarFullPath, cleanRoot+string(os.PathSeparator)) {
			return system.ServiceSpec{}, "", fmt.Errorf("JAR 路径越界")
		}

		var jvmOpts, appCLIArgs []string
		hasHeapFlag := false
		hasPortFlag := false
		for _, a := range userArgs {
			if strings.HasPrefix(a, "-Xmx") || strings.HasPrefix(a, "-XX:MaxRAMPercentage") {
				hasHeapFlag = true
			}
			if strings.HasPrefix(a, "-Dserver.port=") || strings.HasPrefix(a, "--server.port") {
				hasPortFlag = true
			}
			if strings.HasPrefix(a, "-X") || strings.HasPrefix(a, "-D") ||
				strings.HasPrefix(a, "-javaagent:") || strings.HasPrefix(a, "-agentlib:") ||
				a == "-ea" || a == "-da" || a == "-server" {
				jvmOpts = append(jvmOpts, a)
			} else {
				appCLIArgs = append(appCLIArgs, a)
			}
		}

		var args []string
		if !hasHeapFlag {
			args = append(args, "-Xms128m", "-Xmx512m")
		}
		args = append(args, jvmOpts...)
		args = append(args, "-Djava.awt.headless=true")
		if !hasPortFlag {
			args = append(args, "-Dserver.port="+portStr)
		}
		args = append(args, "-jar", jarFullPath)
		args = append(args, appCLIArgs...)

		javaBin := ResolveSiteJavaBinary(ctx, cfg, st, site.AppRuntime)
		javaHome := ""
		if filepath.Base(filepath.Dir(javaBin)) == "bin" {
			candHome := filepath.Dir(filepath.Dir(javaBin))
			if candHome != "/" && candHome != "/usr" {
				javaHome = candHome
			}
		}

		envContent, err := FormatValidatedEnv(site.AppEnv, map[string]string{
			"PORT":        portStr,
			"SERVER_PORT": portStr,
			"JAVA_HOME":   javaHome,
		})
		if err != nil {
			return system.ServiceSpec{}, "", err
		}

		return system.ServiceSpec{
			Name:        unitName,
			Description: fmt.Sprintf("ZeroPanel Java Website #%d (%s)", site.ID, site.Name),
			Binary:      javaBin,
			Args:        args,
			User:        site.SiteUser,
			Group:       site.SiteUser,
			WorkingDir:  cleanRoot,
			EnvFile:     envPath,
			LogPath:     logPath,
		}, envContent, nil

	case "python":
		mode := strings.ToLower(strings.TrimSpace(site.AppRuntime))
		if mode == "" {
			mode = "uvicorn"
		}
		entry := strings.TrimSpace(site.AppEntry)
		var args []string

		switch mode {
		case "uvicorn":
			if entry == "" {
				entry = "main:app"
			}
			if !pythonModuleEntryRe.MatchString(entry) || strings.HasPrefix(entry, "-") {
				return system.ServiceSpec{}, "", fmt.Errorf("Uvicorn 启动入口格式无效（示例: main:app）")
			}
			args = []string{"-m", "uvicorn", entry, "--host", "127.0.0.1", "--port", portStr}
			args = append(args, userArgs...)

		case "gunicorn":
			if entry == "" {
				entry = "app:app"
			}
			if !pythonModuleEntryRe.MatchString(entry) || strings.HasPrefix(entry, "-") {
				return system.ServiceSpec{}, "", fmt.Errorf("Gunicorn 启动入口格式无效（示例: app:app 或 config.wsgi:application）")
			}
			args = []string{"-m", "gunicorn", entry, "--bind", "127.0.0.1:" + portStr}
			hasWorkers := false
			for _, a := range userArgs {
				if a == "-w" || strings.HasPrefix(a, "-w") || strings.HasPrefix(a, "--workers") {
					hasWorkers = true
					break
				}
			}
			if !hasWorkers {
				args = append(args, "-w", "2")
			}
			args = append(args, userArgs...)

		case "python":
			if entry == "" {
				entry = "app.py"
			}
			if strings.Contains(entry, "..") || strings.HasPrefix(entry, "/") {
				return system.ServiceSpec{}, "", fmt.Errorf("Python 脚本入口须为项目目录内的相对路径，不允许包含 .. 或以 / 开头")
			}
			relScript := strings.TrimPrefix(filepath.Clean("/"+entry), "/")
			if strings.ContainsAny(relScript, " \t"+unsafeArgChars) || !strings.HasSuffix(strings.ToLower(relScript), ".py") {
				return system.ServiceSpec{}, "", fmt.Errorf("Python 脚本模式入口须为相对项目目录的 .py 文件（如 app.py）")
			}
			scriptFullPath := filepath.Join(cleanRoot, relScript)
			if !strings.HasPrefix(scriptFullPath, cleanRoot+string(os.PathSeparator)) {
				return system.ServiceSpec{}, "", fmt.Errorf("Python 脚本路径越界")
			}
			args = append([]string{scriptFullPath}, userArgs...)

		default:
			return system.ServiceSpec{}, "", fmt.Errorf("不支持的 Python 运行模式 %q（支持 uvicorn / gunicorn / python）", mode)
		}

		pyDefaults := map[string]string{
			"PORT":             portStr,
			"HOST":             "127.0.0.1",
			"PYTHONUNBUFFERED": "1",
		}
		// Automatically expose `<root_dir>/src` via PYTHONPATH for src-layout Python projects when user didn't override it.
		srcDir := filepath.Join(cleanRoot, "src")
		if sInfo, sErr := os.Lstat(srcDir); sErr == nil && sInfo.IsDir() && sInfo.Mode()&os.ModeSymlink == 0 {
			pyDefaults["PYTHONPATH"] = srcDir
		}
		envContent, err := FormatValidatedEnv(site.AppEnv, pyDefaults)
		if err != nil {
			return system.ServiceSpec{}, "", err
		}

		return system.ServiceSpec{
			Name:        unitName,
			Description: fmt.Sprintf("ZeroPanel Python Website #%d (%s)", site.ID, site.Name),
			Binary:      ResolvePythonBinary(ctx, st, cleanRoot, site.PythonRuntime),
			Args:        args,
			User:        site.SiteUser,
			Group:       site.SiteUser,
			WorkingDir:  cleanRoot,
			EnvFile:     envPath,
			LogPath:     logPath,
		}, envContent, nil
	}

	return system.ServiceSpec{}, "", fmt.Errorf("unsupported site type %q", site.SiteType)
}

// ValidateRawServiceUnit ensures expert-edited systemd/OpenRC service definitions remain non-empty and never escalate to root (§9.3.1).
func ValidateRawServiceUnit(raw string) error {
	trimmed := strings.TrimSpace(raw)
	if trimmed == "" {
		return fmt.Errorf("自定义系统服务单元内容不能为空")
	}
	hasNonRootUser := false
	for _, line := range strings.Split(trimmed, "\n") {
		clean := strings.TrimSpace(line)
		if clean == "" || strings.HasPrefix(clean, "#") || strings.HasPrefix(clean, ";") {
			continue
		}
		lower := strings.ToLower(strings.ReplaceAll(strings.ReplaceAll(strings.ReplaceAll(clean, " ", ""), `"`, ""), `'`, ""))
		if strings.HasPrefix(lower, "user=") {
			val := strings.TrimPrefix(lower, "user=")
			if val == "" || val == "root" || val == "0" {
				return fmt.Errorf("安全策略拦截：禁止将网站应用守护服务设置为以 root 用户运行")
			}
			hasNonRootUser = true
		}
		if strings.HasPrefix(lower, "command_user=") {
			val := strings.TrimPrefix(lower, "command_user=")
			userPart, _, _ := strings.Cut(val, ":")
			if userPart == "" || userPart == "root" || userPart == "0" {
				return fmt.Errorf("安全策略拦截：禁止将网站应用守护服务设置为以 root 用户运行")
			}
			hasNonRootUser = true
		}
	}
	if !hasNonRootUser {
		return fmt.Errorf("安全策略拦截：自定义服务单元必须显式指定非 root 的 User= 或 command_user=")
	}
	return nil
}

// SyncAllAppServices reconciles `zp-app-<id>` system services across all Java/Python sites (§9.3.2).
// Services run directly under systemd/OpenRC so stopping or uninstalling ZeroPanel never interrupts hosted apps.
func SyncAllAppServices(ctx context.Context, plat system.Platform, cfg *config.Config, st *store.Store) error {
	if cfg == nil || st == nil {
		return nil
	}
	sites, err := st.ListSites(ctx)
	if err != nil {
		return err
	}

	stateDir := AppServicesStateDir(cfg)
	if err := os.MkdirAll(stateDir, 0o700); err != nil {
		return err
	}
	if os.Geteuid() == 0 {
		_ = os.MkdirAll("/etc/default", 0o755)
		_ = os.MkdirAll("/var/log/zp-apps", 0o755)
	} else {
		_ = os.MkdirAll(filepath.Join(cfg.Paths.LogDir, "sites"), 0o755)
	}

	activeUnits := make(map[string]bool)
	isRoot := os.Geteuid() == 0
	hasInit := plat != nil && plat.Service().Name() != "none"

	for _, site := range sites {
		if !site.Enabled || (site.SiteType != "java" && site.SiteType != "python") {
			continue
		}
		spec, envContent, err := BuildAppServiceSpecWithStore(ctx, plat, cfg, st, site)
		if err != nil {
			return err
		}
		activeUnits[spec.Name] = true

		envChanged, err := writeFileIfChanged(spec.EnvFile, []byte(envContent), 0o600)
		if err != nil {
			return err
		}
		unitPreview := svc.RenderSystemdUnit(spec)
		if plat != nil && plat.Service().Name() == "openrc" {
			unitPreview = svc.RenderOpenRCScript(spec)
		}
		hasRawUnit := strings.TrimSpace(site.RawServiceUnit) != ""
		if hasRawUnit {
			if err := ValidateRawServiceUnit(site.RawServiceUnit); err != nil {
				return err
			}
			unitPreview = strings.TrimRight(site.RawServiceUnit, "\r\n") + "\n"
		}
		unitChanged, err := writeFileIfChanged(AppPreviewUnitPath(cfg, site.ID), []byte(unitPreview), 0o644)
		if err != nil {
			return err
		}

		// Ensure log file exists and is writable by the isolated site user
		ensureSiteLogFile(spec.LogPath, site.SiteUser)

		if isRoot && hasInit {
			if hasRawUnit {
				if plat.Service().Name() == "openrc" {
					if _, wErr := writeFileIfChanged(filepath.Join("/etc/init.d", spec.Name), []byte(unitPreview), 0o755); wErr != nil {
						return fmt.Errorf("写入自定义 OpenRC 服务 %s 失败: %w", spec.Name, wErr)
					}
				} else {
					if _, wErr := writeFileIfChanged(filepath.Join("/etc/systemd/system", spec.Name+".service"), []byte(unitPreview), 0o644); wErr != nil {
						return fmt.Errorf("写入自定义 systemd 服务 %s 失败: %w", spec.Name, wErr)
					}
					_ = osexec.CommandContext(ctx, "systemctl", "daemon-reload").Run()
				}
			} else {
				if err := plat.Service().Install(spec); err != nil {
					return fmt.Errorf("安装应用服务 %s 失败: %w", spec.Name, err)
				}
			}
			_ = plat.Service().Enable(spec.Name)

			// Start/restart automatically if artifact is ready on disk
			if appArtifactExists(site) {
				stSvc, _ := plat.Service().Status(spec.Name)
				if !stSvc.Running {
					_ = plat.Service().Start(spec.Name)
				} else if envChanged || unitChanged {
					_ = plat.Service().Restart(spec.Name)
				}
			}
		}
	}

	// Clean up stale zp-app-* state files & system services for disabled/deleted/converted sites
	entries, _ := os.ReadDir(stateDir)
	for _, ent := range entries {
		name := ent.Name()
		var unit string
		switch {
		case strings.HasPrefix(name, "zp-app-") && strings.HasSuffix(name, ".service"):
			unit = strings.TrimSuffix(name, ".service")
		case strings.HasPrefix(name, "zp-app-") && strings.HasSuffix(name, ".env"):
			unit = strings.TrimSuffix(name, ".env")
		default:
			continue
		}
		if !activeUnits[unit] {
			_ = os.Remove(filepath.Join(stateDir, name))
			if isRoot {
				_ = os.Remove(filepath.Join("/etc/default", unit))
				if hasInit {
					_ = plat.Service().Uninstall(unit)
				}
			}
		}
	}

	return nil
}

func appArtifactExists(site store.Site) bool {
	if site.SiteType == "java" {
		rel := strings.TrimPrefix(filepath.Clean("/"+strings.TrimSpace(site.AppEntry)), "/")
		if rel == "" || rel == "." {
			rel = "app.jar"
		}
		_, err := os.Stat(filepath.Join(site.RootDir, rel))
		return err == nil
	}
	_, err := os.Stat(site.RootDir)
	return err == nil
}

func ensureSiteLogFile(logPath, siteUser string) {
	if logPath == "" {
		return
	}
	_ = os.MkdirAll(filepath.Dir(logPath), 0o755)
	if _, err := os.Stat(logPath); os.IsNotExist(err) {
		_ = os.WriteFile(logPath, nil, 0o640)
	}
	if os.Geteuid() == 0 && siteUser != "" {
		if u, err := osuser.Lookup(siteUser); err == nil {
			uid, _ := strconv.Atoi(u.Uid)
			gid, _ := strconv.Atoi(u.Gid)
			_ = os.Chown(logPath, uid, gid)
		}
	}
}

func writeFileIfChanged(path string, content []byte, mode os.FileMode) (bool, error) {
	if existing, err := os.ReadFile(path); err == nil && string(existing) == string(content) {
		return false, nil
	}
	tmp := path + ".tmp"
	if err := os.WriteFile(tmp, content, mode); err != nil {
		return false, err
	}
	if err := os.Rename(tmp, path); err != nil {
		_ = os.Remove(tmp)
		return false, err
	}
	return true, nil
}

// checkDirTraversableForUser verifies that every existing ancestor directory of workDir (and workDir itself)
// grants execute/traverse permission to (uid, gid) so privilege-dropped commands won't fail with an opaque
// "fork/exec ...: permission denied" when a site is placed under /root or another 0700 directory.
func checkDirTraversableForUser(siteUser string, uid, gid uint32, workDir string) error {
	cleaned := filepath.Clean(workDir)
	if cleaned == "" || !filepath.IsAbs(cleaned) {
		return nil
	}
	var dirs []string
	for cur := cleaned; ; cur = filepath.Dir(cur) {
		dirs = append(dirs, cur)
		parent := filepath.Dir(cur)
		if parent == cur {
			break
		}
	}
	// Check from root downwards so we report the highest blocking parent (e.g. /root) first.
	for i := len(dirs) - 1; i >= 0; i-- {
		dir := dirs[i]
		info, err := os.Stat(dir)
		if err != nil {
			continue
		}
		st, ok := info.Sys().(*syscall.Stat_t)
		if !ok {
			continue
		}
		perm := info.Mode().Perm()
		var allowed bool
		switch {
		case st.Uid == uid:
			allowed = perm&0o100 != 0
		case st.Gid == gid:
			allowed = perm&0o010 != 0
		default:
			allowed = perm&0o001 != 0
		}
		if !allowed {
			if dir == cleaned {
				return fmt.Errorf("站点运行用户 %s (uid=%d) 无权进入项目目录 %s（当前权限 %04o），请检查目录属主与权限", siteUser, uid, dir, perm)
			}
			return fmt.Errorf("站点运行用户 %s (uid=%d) 无法穿透父目录 %s（当前权限 %04o）以访问 %s；请避免将项目放在 /root 等仅 root 可访问的目录，建议迁移至 /srv、/opt 或 /var/www", siteUser, uid, dir, perm, cleaned)
		}
	}
	return nil
}

// IsPythonVenvReady reports whether `<root_dir>/.venv` is a complete virtual environment
// (containing pyvenv.cfg, python, and pip) rather than a half-created directory left after ensurepip failure.
func IsPythonVenvReady(rootDir string) bool {
	if strings.TrimSpace(rootDir) == "" {
		return false
	}
	venvDir := filepath.Join(rootDir, ".venv")
	for _, rel := range []string{"pyvenv.cfg", filepath.Join("bin", "python"), filepath.Join("bin", "pip")} {
		st, err := os.Stat(filepath.Join(venvDir, rel))
		if err != nil || st.IsDir() {
			return false
		}
	}
	return true
}

func isMissingEnsurepipError(out string) bool {
	lower := strings.ToLower(out)
	return strings.Contains(lower, "ensurepip is not available") ||
		strings.Contains(lower, "no module named ensurepip") ||
		strings.Contains(lower, "no module named 'ensurepip'") ||
		strings.Contains(lower, "no module named venv") ||
		strings.Contains(lower, "no module named 'venv'") ||
		(strings.Contains(lower, "ensurepip") && strings.Contains(lower, "python3") && strings.Contains(lower, "-venv"))
}

func inferAptPythonVenvPackages(ctx context.Context, pyBin, errOut string) []string {
	seen := make(map[string]struct{})
	var pkgs []string
	add := func(p string) {
		p = strings.TrimSpace(p)
		if p == "" {
			return
		}
		if _, ok := seen[p]; ok {
			return
		}
		seen[p] = struct{}{}
		pkgs = append(pkgs, p)
	}

	// 1. Prefer the exact package name suggested by Debian/Ubuntu's venv message (e.g. "python3.13-venv").
	for _, m := range aptPythonVenvPkgRe.FindAllString(errOut, -1) {
		if m != "python3-venv" {
			add(m)
		}
	}

	// 2. Probe the interpreter's major.minor version (e.g. "3.13" -> "python3.13-venv").
	if strings.TrimSpace(pyBin) != "" {
		probeCtx, cancel := context.WithTimeout(ctx, 5*time.Second)
		defer cancel()
		if out, err := osexec.CommandContext(probeCtx, pyBin, "-c", "import sys; print(f'{sys.version_info.major}.{sys.version_info.minor}')").Output(); err == nil {
			ver := strings.TrimSpace(string(out))
			if pythonMajorMinorRe.MatchString(ver) {
				add("python" + ver + "-venv")
			}
		}
	}

	// 3. Fallback to the distro metapackage.
	add("python3-venv")
	return pkgs
}

func safeRemoveIncompleteVenv(venvDir string) {
	if linfo, err := os.Lstat(venvDir); err == nil && linfo.IsDir() && linfo.Mode()&os.ModeSymlink == 0 {
		_ = os.RemoveAll(venvDir)
	}
}

func tryAutoInstallPythonVenv(ctx context.Context, plat system.Platform, pyBin, errOut string, logOut io.Writer) bool {
	if plat == nil || plat.Pkg() == nil || plat.Pkg().Name() != "apt" {
		return false
	}
	candidates := inferAptPythonVenvPackages(ctx, pyBin, errOut)
	for _, pkg := range candidates {
		fmt.Fprintf(logOut, "==> 检测到系统缺少 ensurepip/venv 模块，正在通过 apt 自动安装 %s...\n", pkg)
		if err := plat.Pkg().Install(ctx, []string{pkg}, logOut); err == nil {
			fmt.Fprintf(logOut, "==> 已自动安装 %s，正在重新创建虚拟环境...\n", pkg)
			return true
		} else {
			fmt.Fprintf(logOut, "==> 自动安装 %s 未成功 (%v)，尝试回退方案...\n", pkg, err)
		}
	}
	return false
}

// runCommandAsSiteUser runs an external command dropped to the site's unprivileged UID/GID
// so untrusted site files (e.g. requirements.txt, setup.py, .pth, .venv/bin/pip) can never execute as root.
func runCommandAsSiteUser(ctx context.Context, timeout time.Duration, siteUser, workDir string, name string, args ...string) (string, error) {
	if strings.TrimSpace(siteUser) == "" || siteUser == "root" {
		return "", fmt.Errorf("拒绝以未隔离用户 %q 执行站点构建命令", siteUser)
	}
	u, err := osuser.Lookup(siteUser)
	if err != nil {
		return "", fmt.Errorf("查找站点运行用户 %q 失败: %w", siteUser, err)
	}
	uid, err1 := strconv.Atoi(u.Uid)
	gid, err2 := strconv.Atoi(u.Gid)
	if err1 != nil || err2 != nil || uid <= 0 || gid <= 0 {
		return "", fmt.Errorf("拒绝以特权 UID/GID (%d:%d) 执行站点构建命令", uid, gid)
	}
	if err := checkDirTraversableForUser(siteUser, uint32(uid), uint32(gid), workDir); err != nil {
		return "", err
	}

	runCtx, cancel := context.WithTimeout(ctx, timeout)
	defer cancel()

	cmd := osexec.CommandContext(runCtx, name, args...)
	cmd.Dir = workDir
	cmd.Env = []string{
		"PATH=/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin",
		"LANG=C.UTF-8",
		"HOME=" + workDir,
		"PIP_NO_USER=1",
		"PIP_DISABLE_PIP_VERSION_CHECK=1",
		"PYTHONNOUSERSITE=1",
	}
	cmd.SysProcAttr = &syscall.SysProcAttr{
		Credential: &syscall.Credential{
			Uid:    uint32(uid),
			Gid:    uint32(gid),
			Groups: []uint32{uint32(gid)},
		},
	}
	outBytes, err := cmd.CombinedOutput()
	return strings.TrimSpace(string(outBytes)), err
}

// BuildPythonVenv creates `<root_dir>/.venv` using the site's chosen Python interpreter and installs dependencies (§9.3.2).
func BuildPythonVenv(ctx context.Context, runner *sysExec.Runner, plat system.Platform, st *store.Store, site store.Site, activeEngine string, logOut io.Writer) error {
	if site.SiteType != "python" {
		return fmt.Errorf("仅 Python 网站支持构建虚拟环境")
	}
	if err := os.MkdirAll(site.RootDir, 0o750); err != nil {
		return err
	}
	venvDir := filepath.Join(site.RootDir, ".venv")
	if linfo, err := os.Lstat(venvDir); err == nil && linfo.Mode()&os.ModeSymlink != 0 {
		return fmt.Errorf("安全策略拦截：拒绝在符号链接目录 %s 上构建虚拟环境", venvDir)
	}
	pySys := ResolveSitePythonBaseBinary(ctx, st, site.PythonRuntime)
	fmt.Fprintf(logOut, "==> 使用基础解释器 %s 准备虚拟环境: %s\n", pySys, venvDir)

	if os.Geteuid() == 0 && runner != nil {
		hadReadyVenv := IsPythonVenvReady(site.RootDir)
		// Ensure site.RootDir is owned by the unprivileged site user BEFORE dropping privileges to create .venv.
		_, _ = InspectOrFixSitePermissions(plat, site, activeEngine, true)
		if linfo, err := os.Lstat(venvDir); err == nil && linfo.Mode()&os.ModeSymlink != 0 {
			return fmt.Errorf("安全策略拦截：拒绝在符号链接目录 %s 上构建虚拟环境", venvDir)
		}

		out, err := runCommandAsSiteUser(ctx, 3*time.Minute, site.SiteUser, site.RootDir, pySys, "-m", "venv", venvDir)
		if err != nil && isMissingEnsurepipError(out) {
			if !hadReadyVenv {
				safeRemoveIncompleteVenv(venvDir)
			}
			if tryAutoInstallPythonVenv(ctx, plat, pySys, out, logOut) {
				out, err = runCommandAsSiteUser(ctx, 3*time.Minute, site.SiteUser, site.RootDir, pySys, "-m", "venv", venvDir)
			}
		}
		if err != nil {
			if !hadReadyVenv && !IsPythonVenvReady(site.RootDir) {
				safeRemoveIncompleteVenv(venvDir)
			}
			return fmt.Errorf("创建 Python venv 失败 (请确认已安装 python3-venv): %v %s", err, out)
		}
		fmt.Fprintln(logOut, "==> .venv 创建完成")

		pipBin := filepath.Join(venvDir, "bin", "pip")
		var basePkgs []string
		switch strings.ToLower(strings.TrimSpace(site.AppRuntime)) {
		case "", "uvicorn":
			basePkgs = append(basePkgs, "uvicorn")
		case "gunicorn":
			basePkgs = append(basePkgs, "gunicorn")
		}
		if len(basePkgs) > 0 {
			fmt.Fprintf(logOut, "==> 安装运行框架依赖: %v\n", basePkgs)
			args := append([]string{"install", "--disable-pip-version-check", "--no-user"}, basePkgs...)
			if out, err := runCommandAsSiteUser(ctx, 5*time.Minute, site.SiteUser, site.RootDir, pipBin, args...); err != nil {
				return fmt.Errorf("安装 %v 失败: %v %s", basePkgs, err, out)
			}
		}

		reqFile := filepath.Join(site.RootDir, "requirements.txt")
		reqInstallsSelf := false
		if lst, err := os.Lstat(reqFile); err == nil && lst.Mode().IsRegular() {
			if rawReq, rErr := os.ReadFile(reqFile); rErr == nil {
				for _, line := range strings.Split(string(rawReq), "\n") {
					t := strings.TrimSpace(line)
					if t == "." || t == "./" || t == "-e ." || t == "-e ./" || t == "--editable ." || t == "--editable ./" {
						reqInstallsSelf = true
						break
					}
				}
			}
			fmt.Fprintf(logOut, "==> 检测到 requirements.txt，正在以低权限用户 %s 安装项目依赖...\n", site.SiteUser)
			if out, err := runCommandAsSiteUser(ctx, 10*time.Minute, site.SiteUser, site.RootDir, pipBin, "install", "--disable-pip-version-check", "--no-user", "-r", reqFile); err != nil {
				return fmt.Errorf("安装 requirements.txt 失败: %v %s", err, out)
			}
			fmt.Fprintln(logOut, "==> requirements.txt 安装完成")
		}

		// Auto-install local package & dependencies for pyproject.toml / setup.py projects.
		if !reqInstallsSelf && hasLocalPythonProjectManifest(site.RootDir) {
			fmt.Fprintf(logOut, "==> 检测到 pyproject.toml / setup.py，正在以低权限用户 %s 安装本地项目包 (-e .)...\n", site.SiteUser)
			if out, err := runCommandAsSiteUser(ctx, 10*time.Minute, site.SiteUser, site.RootDir, pipBin, "install", "--disable-pip-version-check", "--no-user", "-e", "."); err != nil {
				fmt.Fprintf(logOut, "==> 可编辑安装 (-e .) 未成功，尝试标准安装 (pip install .)...\n")
				if out2, err2 := runCommandAsSiteUser(ctx, 10*time.Minute, site.SiteUser, site.RootDir, pipBin, "install", "--disable-pip-version-check", "--no-user", "."); err2 != nil {
					return fmt.Errorf("安装本地 Python 项目失败: %v %s (editable error: %s)", err2, out2, out)
				}
			}
			fmt.Fprintln(logOut, "==> 本地 Python 项目包安装完成")
		}
	} else {
		// Non-root dev/test mode: materialize `.venv` layout without external PyPI network dependency
		binDir := filepath.Join(venvDir, "bin")
		if err := os.MkdirAll(binDir, 0o750); err != nil {
			return err
		}
		_ = os.WriteFile(filepath.Join(venvDir, "pyvenv.cfg"), []byte(fmt.Sprintf("home = %s\ninclude-system-site-packages = false\n", filepath.Dir(pySys))), 0o640)
		_ = os.WriteFile(filepath.Join(binDir, "python"), []byte(fmt.Sprintf("#!%s\nimport sys, runpy\n", pySys)), 0o750)
		_ = os.WriteFile(filepath.Join(binDir, "pip"), []byte("#!/bin/sh\nexit 0\n"), 0o750)
		fmt.Fprintf(logOut, "[dev-mode] 已基于 %s 创建模拟虚拟环境 %s (runtime=%s)\n", pySys, venvDir, site.AppRuntime)
	}

	// Fix permissions & preserve executable bit on .venv/bin/* without following symlinks
	_, _ = InspectOrFixSitePermissions(plat, site, activeEngine, true)
	venvBinDir := filepath.Join(venvDir, "bin")
	if linfo, err := os.Lstat(venvBinDir); err == nil && linfo.IsDir() && linfo.Mode()&os.ModeSymlink == 0 {
		_ = security.WalkNoFollow(venvBinDir, func(dirFD int, name, relPath string, st security.SafeStat) error {
			if relPath != "." && st.IsRegular() {
				_ = security.ChmodAtNoFollow(dirFD, name, 0o750)
			}
			return nil
		})
	}
	return nil
}

func hasLocalPythonProjectManifest(rootDir string) bool {
	for _, name := range []string{"pyproject.toml", "setup.py"} {
		if lst, err := os.Lstat(filepath.Join(rootDir, name)); err == nil && lst.Mode().IsRegular() {
			return true
		}
	}
	return false
}

// ParseSafePipPackages validates a whitespace/comma/newline-separated list of PyPI package specifiers
// (e.g. "wxpush", "requests>=2.31,<3", "uvicorn[standard]==0.30.0") while blocking pip flags, URLs, and shell chars.
func ParseSafePipPackages(raw string) ([]string, error) {
	trimmed := strings.TrimSpace(raw)
	if trimmed == "" {
		return nil, fmt.Errorf("请输入要安装的 Python 包名（如 wxpush 或 requests>=2.31）")
	}
	if strings.ContainsAny(trimmed, ";|&$`(){}\\'\"\r\x00") {
		return nil, fmt.Errorf("包名列表包含非法字符")
	}
	tokens := strings.Fields(trimmed)
	if len(tokens) == 0 {
		return nil, fmt.Errorf("请输入要安装的 Python 包名")
	}
	if len(tokens) > 32 {
		return nil, fmt.Errorf("单次最多安装 32 个依赖包")
	}
	var out []string
	seen := make(map[string]struct{}, len(tokens))
	for _, tok := range tokens {
		tok = strings.TrimRight(strings.TrimSpace(tok), ",")
		if tok == "" {
			continue
		}
		if strings.HasPrefix(tok, "-") || strings.Contains(tok, "..") || strings.Contains(tok, "://") || !pipPackageSpecRe.MatchString(tok) {
			return nil, fmt.Errorf("无效或不支持的 Python 包名规格 %q（仅支持标准 PyPI 包名及版本约束，如 wxpush、requests>=2.31）", tok)
		}
		if _, dup := seen[tok]; dup {
			continue
		}
		seen[tok] = struct{}{}
		out = append(out, tok)
	}
	if len(out) == 0 {
		return nil, fmt.Errorf("请输入要安装的 Python 包名")
	}
	return out, nil
}

// InstallPythonPackages installs one or more validated PyPI packages into `<root_dir>/.venv` as the isolated site user.
// If `.venv` is not yet ready, it automatically bootstraps `.venv` first.
func InstallPythonPackages(ctx context.Context, runner *sysExec.Runner, plat system.Platform, st *store.Store, site store.Site, activeEngine string, packages []string, logOut io.Writer) error {
	if site.SiteType != "python" {
		return fmt.Errorf("仅 Python 网站支持安装虚拟环境依赖包")
	}
	if len(packages) == 0 {
		return fmt.Errorf("未指定要安装的 Python 包")
	}
	if !IsPythonVenvReady(site.RootDir) {
		fmt.Fprintln(logOut, "==> 检测到虚拟环境尚未就绪，先自动创建 .venv...")
		if err := BuildPythonVenv(ctx, runner, plat, st, site, activeEngine, logOut); err != nil {
			return err
		}
	}
	venvDir := filepath.Join(site.RootDir, ".venv")
	if linfo, err := os.Lstat(venvDir); err == nil && linfo.Mode()&os.ModeSymlink != 0 {
		return fmt.Errorf("安全策略拦截：拒绝在符号链接目录 %s 中安装依赖", venvDir)
	}
	pipBin := filepath.Join(venvDir, "bin", "pip")
	fmt.Fprintf(logOut, "==> 正在以低权限用户 %s 安装依赖包: %s\n", site.SiteUser, strings.Join(packages, " "))

	if os.Geteuid() == 0 && runner != nil {
		args := append([]string{"install", "--disable-pip-version-check", "--no-user", "--"}, packages...)
		out, err := runCommandAsSiteUser(ctx, 10*time.Minute, site.SiteUser, site.RootDir, pipBin, args...)
		if out != "" {
			fmt.Fprintln(logOut, out)
		}
		if err != nil {
			return fmt.Errorf("pip 安装失败: %v", err)
		}
		_, _ = InspectOrFixSitePermissions(plat, site, activeEngine, true)
		venvBinDir := filepath.Join(venvDir, "bin")
		if linfo, err := os.Lstat(venvBinDir); err == nil && linfo.IsDir() && linfo.Mode()&os.ModeSymlink == 0 {
			_ = security.WalkNoFollow(venvBinDir, func(dirFD int, name, relPath string, st security.SafeStat) error {
				if relPath != "." && st.IsRegular() {
					_ = security.ChmodAtNoFollow(dirFD, name, 0o750)
				}
				return nil
			})
		}
	} else {
		fmt.Fprintf(logOut, "[dev-mode] 已模拟在 %s 中安装: %s\n", venvDir, strings.Join(packages, " "))
	}
	fmt.Fprintln(logOut, "==> 依赖包安装完成，重启应用服务后生效")
	return nil
}

// ReadAppLogs returns recent stdout/stderr lines from `<log_dir>/sites/site-<id>.log` or systemd/OpenRC logs.
func ReadAppLogs(plat system.Platform, cfg *config.Config, siteID int64, lines int) string {
	if lines <= 0 || lines > 1000 {
		lines = 200
	}
	logPath := AppLogPath(cfg, siteID)
	if raw, err := os.ReadFile(logPath); err == nil && len(strings.TrimSpace(string(raw))) > 0 {
		all := strings.Split(strings.TrimRight(string(raw), "\n"), "\n")
		if len(all) > lines {
			all = all[len(all)-lines:]
		}
		return strings.Join(all, "\n")
	}
	if plat != nil && plat.Service().Name() != "none" {
		if out, err := plat.Service().Logs(ServiceUnitName(siteID), lines); err == nil && strings.TrimSpace(out) != "" {
			return out
		}
	}
	return "(暂无应用输出日志；上传 JAR / Python 代码并启动服务后将在此显示标准输出与错误日志)"
}
