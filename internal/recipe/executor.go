package recipe

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"time"

	"github.com/NotPeppa/ZeroPanel/internal/config"
	"github.com/NotPeppa/ZeroPanel/internal/security"
	"github.com/NotPeppa/ZeroPanel/internal/store"
	"github.com/NotPeppa/ZeroPanel/internal/system"
	sysExec "github.com/NotPeppa/ZeroPanel/internal/system/exec"
)

const appSecretPurpose = "app-secrets"

type InstallHooks struct {
	HTTPClient      *http.Client
	HealthProbeFunc func(ctx context.Context, tcpAddr string, timeout time.Duration) error
}

// Executor runs declarative recipe installations with LIFO reverse rollback on any failure (§14).
type Executor struct {
	plat    system.Platform
	cfg     *config.Config
	store   *store.Store
	sealBox *security.SealBox
	runner  *sysExec.Runner
	hooks   InstallHooks
}

func NewExecutor(plat system.Platform, cfg *config.Config, st *store.Store, sealBox *security.SealBox, runner *sysExec.Runner, hooks InstallHooks) *Executor {
	return &Executor{
		plat:    plat,
		cfg:     cfg,
		store:   st,
		sealBox: sealBox,
		runner:  runner,
		hooks:   hooks,
	}
}

func (e *Executor) Install(ctx context.Context, r *Recipe, userParams map[string]string, repoPolicy string, logOut io.Writer, setProgress func(int)) (*store.AppRecord, error) {
	if logOut == nil {
		logOut = io.Discard
	}
	if setProgress == nil {
		setProgress = func(int) {}
	}

	// 1. Parse & validate parameters
	pubParams, secParams, merged, err := r.ResolveParams(userParams, nil)
	if err != nil {
		return nil, err
	}

	// 2. Match platform & version-conditional source, then interpolate template fields
	rawSrc, reason := r.MatchSourceWithParams(e.plat.Info(), repoPolicy, merged)
	if rawSrc == nil {
		return nil, errors.New(reason)
	}
	src, err := RenderSourceSpec(rawSrc, merged)
	if err != nil {
		return nil, err
	}

	var rollbacks []func()
	runRollbacks := func(cause error) error {
		fmt.Fprintf(logOut, "\n[ROLLBACK] 安装步骤失败 (%v)，开始按逆序自动回滚已完成的操作...\n", cause)
		for i := len(rollbacks) - 1; i >= 0; i-- {
			rollbacks[i]()
		}
		fmt.Fprintln(logOut, "[ROLLBACK] 逆序回滚已完成，系统已恢复干净状态。")
		return cause
	}

	setProgress(15)
	effVersion := r.Version
	if v := strings.TrimSpace(merged["db_version"]); v != "" && v != "distro" {
		effVersion = v
	}
	fmt.Fprintf(logOut, "==> 准备安装 %s (v%s, source=%s, packages=%v)\n", r.Name, effVersion, src.Type, src.Packages)

	isRoot := os.Geteuid() == 0
	var installedBinPath string

	// 2.5 Enable vendor repository / module stream if declared by the selected version source
	if isRoot && src.Type == "pkg" && len(src.Repos) > 0 && e.runner != nil {
		e.prepareVendorRepos(ctx, r.ID, src.Repos, merged["db_version"], logOut)
	}

	// 3. Install via `pkg` or `binary` (§14)
	if src.Type == "pkg" {
		if isRoot {
			if err := e.plat.Pkg().Install(ctx, src.Packages, logOut); err != nil {
				return nil, runRollbacks(fmt.Errorf("安装软件包失败: %w", err))
			}
			pkgsCopy := append([]string{}, src.Packages...)
			rollbacks = append(rollbacks, func() {
				fmt.Fprintf(logOut, "  <- 回滚卸载软件包 %v\n", pkgsCopy)
				_ = e.plat.Pkg().Remove(context.Background(), pkgsCopy, logOut)
			})
		} else {
			fmt.Fprintf(logOut, "[dev-mode] Simulated package install: %v\n", src.Packages)
		}
	} else if src.Type == "binary" {
		binURL, err := RenderTemplateString(src.BinaryURL, merged)
		if err != nil {
			return nil, runRollbacks(err)
		}
		installedBinPath = filepath.Join(e.cfg.Paths.DataDir, "bin", r.ID)
		if err := e.downloadAndVerifyBinary(ctx, binURL, src.SHA256, installedBinPath); err != nil {
			return nil, runRollbacks(err)
		}
		binCopy := installedBinPath
		rollbacks = append(rollbacks, func() {
			fmt.Fprintf(logOut, "  <- 回滚清理二进制文件 %s\n", binCopy)
			_ = os.Remove(binCopy)
		})
	}

	setProgress(45)

	// 4. Render configuration template & backup previous config
	targetConfPath := e.effectiveConfigPath(r.ID, src.ConfigPath)
	merged["config_path"] = targetConfPath
	effDataDir := e.effectiveDataDir(r.ID, src.DataDir)
	merged["data_dir"] = effDataDir
	if effDataDir != "" {
		_ = os.MkdirAll(effDataDir, 0o750)
	}

	renderedConf, err := r.RenderConfig(e.cfg.Paths.DataDir, merged)
	if err != nil {
		return nil, runRollbacks(err)
	}
	if renderedConf != "" && targetConfPath != "" {
		var prevConfBytes []byte
		hadPrevConf := false
		if raw, err := os.ReadFile(targetConfPath); err == nil {
			prevConfBytes = raw
			hadPrevConf = true
		}
		mode := parseFileMode(r.Config.Mode, 0o640)
		if err := os.MkdirAll(filepath.Dir(targetConfPath), 0o755); err != nil {
			return nil, runRollbacks(err)
		}
		if err := os.WriteFile(targetConfPath, []byte(renderedConf), mode); err != nil {
			return nil, runRollbacks(fmt.Errorf("写入配置文件 %s 失败: %w", targetConfPath, err))
		}
		confCopy := targetConfPath
		rollbacks = append(rollbacks, func() {
			if hadPrevConf {
				fmt.Fprintf(logOut, "  <- 回滚恢复原配置文件 %s\n", confCopy)
				_ = os.WriteFile(confCopy, prevConfBytes, mode)
			} else {
				fmt.Fprintf(logOut, "  <- 回滚移除新生成的配置文件 %s\n", confCopy)
				_ = os.Remove(confCopy)
			}
		})
		fmt.Fprintf(logOut, "==> 已渲染配置文件: %s\n", targetConfPath)
	}

	setProgress(65)

	// 5. SELinux port labeling & optional firewall rule
	if isRoot && e.plat.MAC().Enforcing() {
		for _, sp := range r.SELinux.Ports {
			pStr, err := RenderTemplateString(sp.Port, merged)
			if err != nil {
				continue
			}
			portNum, err := strconv.Atoi(pStr)
			if err != nil || portNum <= 0 {
				continue
			}
			proto := sp.Proto
			if proto == "" {
				proto = "tcp"
			}
			_ = e.plat.MAC().AllowPort(portNum, proto, sp.Type)
		}
	}
	if isRoot && merged["expose_port"] == "true" && merged["port"] != "" {
		if portNum, err := strconv.Atoi(merged["port"]); err == nil && portNum > 0 {
			if err := e.plat.Firewall().AllowPort(portNum, "tcp"); err == nil {
				rollbacks = append(rollbacks, func() {
					fmt.Fprintf(logOut, "  <- 回滚关闭防火墙端口 %d/tcp\n", portNum)
					_ = e.plat.Firewall().RemovePort(portNum, "tcp")
				})
			}
		}
	}

	setProgress(80)

	// 6. Initialize DB directory if needed & register/start service
	if isRoot && len(src.InitCmd) > 0 && e.runner != nil {
		// Run init_cmd only when data dir looks uninitialized
		if isDirEmpty(src.DataDir) {
			fmt.Fprintf(logOut, "==> 执行首次初始化命令: %v\n", src.InitCmd)
			_, _ = e.runner.Run(ctx, 60*time.Second, src.InitCmd[0], src.InitCmd[1:]...)
		}
	}

	if isRoot && src.Service != "" {
		if src.Type == "binary" && installedBinPath != "" {
			var renderedArgs []string
			for _, a := range src.BinaryArgs {
				if v, err := RenderTemplateString(a, merged); err == nil {
					renderedArgs = append(renderedArgs, v)
				}
			}
			if err := e.plat.Service().Install(system.ServiceSpec{
				Name:        src.Service,
				Description: r.Name + " (Managed by ZeroPanel)",
				Binary:      installedBinPath,
				Args:        renderedArgs,
				LogPath:     filepath.Join(e.cfg.Paths.LogDir, r.ID+".log"),
			}); err != nil {
				return nil, runRollbacks(fmt.Errorf("注册系统服务 %s 失败: %w", src.Service, err))
			}
		}
		_ = e.plat.Service().Enable(src.Service)
		if err := e.plat.Service().Start(src.Service); err != nil {
			return nil, runRollbacks(fmt.Errorf("启动服务 %s 失败: %w", src.Service, err))
		}
		svcName := src.Service
		isBin := src.Type == "binary"
		rollbacks = append(rollbacks, func() {
			fmt.Fprintf(logOut, "  <- 回滚停止并禁用服务 %s\n", svcName)
			if isBin {
				_ = e.plat.Service().Uninstall(svcName)
			} else {
				_ = e.plat.Service().Stop(svcName)
				_ = e.plat.Service().Disable(svcName)
			}
		})
	}

	setProgress(90)

	// 7. Health Check (§14)
	if r.Health.TCP != "" {
		tcpAddr, err := RenderTemplateString(r.Health.TCP, merged)
		if err != nil {
			return nil, runRollbacks(err)
		}
		// Normalize 0.0.0.0 -> 127.0.0.1 for local probe
		if strings.HasPrefix(tcpAddr, "0.0.0.0:") {
			tcpAddr = "127.0.0.1:" + strings.TrimPrefix(tcpAddr, "0.0.0.0:")
		}
		timeout := 30 * time.Second
		if r.Health.Timeout != "" {
			if d, err := time.ParseDuration(r.Health.Timeout); err == nil && d > 0 {
				timeout = d
			}
		}

		probeFn := e.hooks.HealthProbeFunc
		if probeFn == nil {
			if isRoot {
				probeFn = waitTCPHealthy
			} else {
				probeFn = func(context.Context, string, time.Duration) error { return nil }
			}
		}
		fmt.Fprintf(logOut, "==> 正在探测健康检查端点 %s (超时 %s)...\n", tcpAddr, timeout)
		if err := probeFn(ctx, tcpAddr, timeout); err != nil {
			return nil, runRollbacks(fmt.Errorf("应用健康检查未通过 (%s): %w", tcpAddr, err))
		}
	}

	// 8. Encrypt secret parameters & persist in `apps` table (§13 & §14)
	secretsEnc, err := e.encryptSecrets(secParams)
	if err != nil {
		return nil, runRollbacks(err)
	}

	rec := &store.AppRecord{
		ID:            r.ID,
		Name:          r.Name,
		Category:      r.Category,
		RecipeVersion: effVersion,
		InstallType:   src.Type,
		Packages:      src.Packages,
		BinaryPath:    installedBinPath,
		ServiceName:   src.Service,
		ConfigPath:    targetConfPath,
		DataDir:       effDataDir,
		Params:        pubParams,
		SecretsEnc:    secretsEnc,
		Status:        "installed",
	}
	if err := e.store.UpsertApp(ctx, rec); err != nil {
		return nil, runRollbacks(err)
	}
	setProgress(100)
	fmt.Fprintf(logOut, "==> %s 安装并验证成功！\n", r.Name)
	return rec, nil
}

func (e *Executor) UpdateConfig(ctx context.Context, r *Recipe, rec *store.AppRecord, newParams map[string]string) error {
	// Preserve immutable parameters (such as installed `db_version`) from the existing AppRecord
	mergedInput := make(map[string]string, len(newParams)+2)
	for k, v := range newParams {
		mergedInput[k] = v
	}
	for _, p := range r.Params {
		if p.Immutable && rec.Params != nil && rec.Params[p.Key] != "" {
			mergedInput[p.Key] = rec.Params[p.Key]
		}
	}

	existingSecrets, _ := e.DecryptSecrets(rec)
	pubParams, secParams, merged, err := r.ResolveParams(mergedInput, existingSecrets)
	if err != nil {
		return err
	}
	merged["config_path"] = rec.ConfigPath
	merged["data_dir"] = rec.DataDir

	rendered, err := r.RenderConfig(e.cfg.Paths.DataDir, merged)
	if err != nil {
		return err
	}
	if rendered != "" && rec.ConfigPath != "" {
		mode := parseFileMode(r.Config.Mode, 0o640)
		if err := os.MkdirAll(filepath.Dir(rec.ConfigPath), 0o755); err != nil {
			return err
		}
		if err := os.WriteFile(rec.ConfigPath, []byte(rendered), mode); err != nil {
			return err
		}
	}
	if os.Geteuid() == 0 && rec.ServiceName != "" {
		_ = e.plat.Service().Restart(rec.ServiceName)
	}
	enc, err := e.encryptSecrets(secParams)
	if err != nil {
		return err
	}
	rec.Params = pubParams
	rec.SecretsEnc = enc
	return e.store.UpsertApp(ctx, rec)
}

func (e *Executor) Uninstall(ctx context.Context, rec *store.AppRecord, purgeData bool, logOut io.Writer) error {
	if logOut == nil {
		logOut = io.Discard
	}
	isRoot := os.Geteuid() == 0
	if isRoot && rec.ServiceName != "" {
		if rec.InstallType == "binary" {
			_ = e.plat.Service().Uninstall(rec.ServiceName)
		} else {
			_ = e.plat.Service().Stop(rec.ServiceName)
			_ = e.plat.Service().Disable(rec.ServiceName)
		}
	}
	if isRoot && rec.InstallType == "pkg" && len(rec.Packages) > 0 {
		_ = e.plat.Pkg().Remove(ctx, rec.Packages, logOut)
	}
	if rec.BinaryPath != "" {
		_ = os.Remove(rec.BinaryPath)
	}
	if !isRoot && rec.ConfigPath != "" && strings.HasPrefix(rec.ConfigPath, e.cfg.Paths.DataDir) {
		_ = os.Remove(rec.ConfigPath)
	}
	if purgeData && rec.DataDir != "" {
		fmt.Fprintf(logOut, "Purging application data directory %s...\n", rec.DataDir)
		_ = os.RemoveAll(rec.DataDir)
	} else if rec.DataDir != "" {
		fmt.Fprintf(logOut, "Preserving application data directory %s (keep_data_by_default).\n", rec.DataDir)
	}
	return e.store.DeleteApp(ctx, rec.ID)
}

// prepareVendorRepos configures RHEL dnf module streams or vendor repositories for multi-version database installs.
func (e *Executor) prepareVendorRepos(ctx context.Context, appID string, repos []string, dbVer string, logOut io.Writer) {
	info := e.plat.Info()
	if info.Family == "rhel" && dbVer != "" && dbVer != "distro" {
		// Attempt native RHEL/Rocky/Alma AppStream module stream first if available (e.g. mariadb:10.11, postgresql:16, mysql:8.0, redis:7)
		modStream := dbVer
		if appID == "redis" && strings.Contains(dbVer, ".") {
			modStream = strings.Split(dbVer, ".")[0]
		}
		fmt.Fprintf(logOut, "==> 尝试切换 %s 模块流: %s:%s (repos=%v)\n", e.plat.Pkg().Name(), appID, modStream, repos)
		_, _ = e.runner.Run(ctx, 30*time.Second, "dnf", "module", "reset", "-y", appID)
		_, _ = e.runner.Run(ctx, 30*time.Second, "dnf", "module", "enable", "-y", appID+":"+modStream)
	}
}

func (e *Executor) DecryptSecrets(rec *store.AppRecord) (map[string]string, error) {
	if rec == nil || rec.SecretsEnc == "" || e.sealBox == nil {
		return map[string]string{}, nil
	}
	plain, err := e.sealBox.Decrypt(appSecretPurpose, rec.SecretsEnc)
	if err != nil {
		return nil, err
	}
	out := make(map[string]string)
	if err := json.Unmarshal(plain, &out); err != nil {
		return nil, err
	}
	return out, nil
}

func (e *Executor) encryptSecrets(sec map[string]string) (string, error) {
	if len(sec) == 0 || e.sealBox == nil {
		return "", nil
	}
	raw, err := json.Marshal(sec)
	if err != nil {
		return "", err
	}
	return e.sealBox.Encrypt(appSecretPurpose, raw)
}

func (e *Executor) effectiveConfigPath(appID, srcPath string) string {
	if srcPath == "" {
		return ""
	}
	if os.Geteuid() == 0 {
		return srcPath
	}
	return filepath.Join(e.cfg.Paths.DataDir, "apps", appID, filepath.Base(srcPath))
}

func (e *Executor) effectiveDataDir(appID, srcDataDir string) string {
	if os.Geteuid() == 0 {
		return srcDataDir
	}
	return filepath.Join(e.cfg.Paths.DataDir, "apps", appID, "data")
}

func (e *Executor) downloadAndVerifyBinary(ctx context.Context, url, expectedSHA, destPath string) error {
	cli := e.hooks.HTTPClient
	if cli == nil {
		cli = &http.Client{Timeout: 120 * time.Second}
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, url, nil)
	if err != nil {
		return err
	}
	resp, err := cli.Do(req)
	if err != nil {
		return err
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		return fmt.Errorf("下载二进制失败 (HTTP %d)", resp.StatusCode)
	}
	data, err := io.ReadAll(io.LimitReader(resp.Body, 128*1024*1024))
	if err != nil {
		return err
	}
	sum := sha256.Sum256(data)
	gotHex := hex.EncodeToString(sum[:])
	if !strings.EqualFold(gotHex, strings.TrimSpace(expectedSHA)) {
		return fmt.Errorf("二进制 SHA-256 校验不匹配: 期望 %s, 实际 %s", expectedSHA, gotHex)
	}
	if err := os.MkdirAll(filepath.Dir(destPath), 0o755); err != nil {
		return err
	}
	tmp := destPath + ".tmp"
	if err := os.WriteFile(tmp, data, 0o755); err != nil {
		return err
	}
	return os.Rename(tmp, destPath)
}

func waitTCPHealthy(ctx context.Context, addr string, timeout time.Duration) error {
	deadline := time.Now().Add(timeout)
	var lastErr error
	for time.Now().Before(deadline) {
		conn, err := net.DialTimeout("tcp", addr, 1*time.Second)
		if err == nil {
			_ = conn.Close()
			return nil
		}
		lastErr = err
		select {
		case <-ctx.Done():
			return ctx.Err()
		case <-time.After(400 * time.Millisecond):
		}
	}
	if lastErr != nil {
		return lastErr
	}
	return errors.New("TCP 健康检查超时")
}

func parseFileMode(s string, def os.FileMode) os.FileMode {
	s = strings.TrimSpace(s)
	if s == "" {
		return def
	}
	v, err := strconv.ParseUint(s, 8, 32)
	if err != nil {
		return def
	}
	return os.FileMode(v)
}

func isDirEmpty(p string) bool {
	if p == "" {
		return false
	}
	entries, err := os.ReadDir(p)
	if err != nil {
		return true
	}
	return len(entries) == 0
}
