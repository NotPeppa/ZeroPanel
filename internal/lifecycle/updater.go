//go:build unix

package lifecycle

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"os"
	osexec "os/exec"
	"path/filepath"
	"runtime"
	"strings"
	"syscall"
	"time"

	"github.com/NotPeppa/ZeroPanel/internal/config"
	"github.com/NotPeppa/ZeroPanel/internal/ipc"
	"github.com/NotPeppa/ZeroPanel/internal/security"
	"github.com/NotPeppa/ZeroPanel/internal/store"
	"github.com/NotPeppa/ZeroPanel/internal/system"
	"github.com/NotPeppa/ZeroPanel/internal/version"
	"golang.org/x/mod/semver"
)

var (
	ErrHashMismatch        = errors.New("更新包 SHA-256 校验值不匹配，拒绝替换二进制")
	ErrSignatureInvalid    = errors.New("更新包 Minisign 签名校验失败，拒绝安装")
	ErrInsecureDownloadURL = errors.New("未签名更新包必须通过 HTTPS 加密通道下载")
	ErrDowngradeBlocked    = errors.New("拒绝降级安装：目标版本低于当前运行版本")
	ErrUpgradeRolledBack   = errors.New("新版启动后健康检查未通过，已自动回滚至上一版本与升级前数据库")
	ErrNoRollbackSnapshot  = errors.New("未找到可回滚的上一版本二进制 (.prev)")
)

type ReleaseAsset struct {
	URL     string `json:"url"`
	SHA256  string `json:"sha256"`
	Minisig string `json:"minisig"` // Inline 4-line .minisig or URL to .minisig
}

type ReleaseChannelInfo struct {
	Version     string                  `json:"version"`
	PublishedAt string                  `json:"published_at"`
	Notes       string                  `json:"notes"`
	Assets      map[string]ReleaseAsset `json:"assets"`
}

type UpdateManifest struct {
	Stable ReleaseChannelInfo `json:"stable"`
	Beta   ReleaseChannelInfo `json:"beta"`
}

type UpdateCheckResult struct {
	Channel         string       `json:"channel"`
	CurrentVersion  string       `json:"current_version"`
	LatestVersion   string       `json:"latest_version"`
	HasUpdate       bool         `json:"has_update"`
	PublishedAt     string       `json:"published_at"`
	Notes           string       `json:"notes"`
	PlatformKey     string       `json:"platform_key"`
	Asset           ReleaseAsset `json:"asset"`
	RollbackReady   bool         `json:"rollback_ready"`
	RollbackVersion string       `json:"rollback_version,omitempty"`
}

type RollbackMetadata struct {
	PreviousVersion  string    `json:"previous_version"`
	TargetVersion    string    `json:"target_version"`
	BinaryPath       string    `json:"binary_path"`
	PrevBinaryPath   string    `json:"prev_binary_path"`
	PreUpgradeDBPath string    `json:"pre_upgrade_db_path"`
	UpgradedAt       time.Time `json:"upgraded_at"`
}

type UpgradeStatusRecord struct {
	Status          string    `json:"status"` // "running" | "success" | "failed" | "rolled_back"
	TargetVersion   string    `json:"target_version"`
	PreviousVersion string    `json:"previous_version"`
	Message         string    `json:"message"`
	UpdatedAt       time.Time `json:"updated_at"`
}

type UpgradeSpec struct {
	ConfigPath     string `json:"config_path"`
	TargetBinPath  string `json:"target_bin_path"`
	TargetVersion  string `json:"target_version"`
	DownloadURL    string `json:"download_url"`
	ExpectedSHA256 string `json:"expected_sha256"`
	Minisig        string `json:"minisig"`
	PubKey         string `json:"pub_key,omitempty"`
	AllowDowngrade bool   `json:"allow_downgrade,omitempty"`
	Actor          string `json:"actor"`
}

type UpgradeHooks struct {
	HTTPClient      *http.Client
	RestartService  func() error
	WaitHealthyFunc func(ctx context.Context) error
	HealthTimeout   time.Duration
}

func UpgradesDir(dataDir string) string {
	return filepath.Join(dataDir, "upgrades")
}

func RollbackMetaPath(dataDir string) string {
	return filepath.Join(UpgradesDir(dataDir), "rollback_meta.json")
}

func UpgradeStatusPath(dataDir string) string {
	return filepath.Join(UpgradesDir(dataDir), "last_status.json")
}

func ReadRollbackMeta(dataDir string) (*RollbackMetadata, bool) {
	raw, err := os.ReadFile(RollbackMetaPath(dataDir))
	if err != nil {
		return nil, false
	}
	var meta RollbackMetadata
	if err := json.Unmarshal(raw, &meta); err != nil {
		return nil, false
	}
	if meta.PrevBinaryPath == "" || !fileExists(meta.PrevBinaryPath) {
		return nil, false
	}
	return &meta, true
}

func ReadUpgradeStatus(dataDir string) *UpgradeStatusRecord {
	raw, err := os.ReadFile(UpgradeStatusPath(dataDir))
	if err != nil {
		return nil
	}
	var st UpgradeStatusRecord
	if json.Unmarshal(raw, &st) != nil {
		return nil
	}
	return &st
}

func writeUpgradeStatus(dataDir string, rec UpgradeStatusRecord) {
	_ = os.MkdirAll(UpgradesDir(dataDir), 0o700)
	rec.UpdatedAt = time.Now().UTC()
	if b, err := json.MarshalIndent(rec, "", "  "); err == nil {
		_ = os.WriteFile(UpgradeStatusPath(dataDir), b, 0o600)
	}
}

// CheckForUpdate fetches the release manifest ONLY when explicitly requested (§10.5: zero background telemetry).
func CheckForUpdate(ctx context.Context, manifestURL, channel, dataDir string, httpClient *http.Client) (*UpdateCheckResult, error) {
	if strings.TrimSpace(manifestURL) == "" {
		manifestURL = version.DefaultUpdateManifestURL
	}
	channel = strings.ToLower(strings.TrimSpace(channel))
	if channel != "beta" {
		channel = "stable"
	}
	if httpClient == nil {
		httpClient = &http.Client{Timeout: 15 * time.Second}
	}

	if !isAllowedUnsignedDownloadURL(manifestURL) {
		return nil, fmt.Errorf("%w: manifest URL 必须使用 HTTPS", ErrInsecureDownloadURL)
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, manifestURL, nil)
	if err != nil {
		return nil, err
	}
	resp, err := httpClient.Do(req)
	if err != nil {
		return nil, fmt.Errorf("连接更新源失败: %w", err)
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		return nil, fmt.Errorf("更新源返回 HTTP %d", resp.StatusCode)
	}

	var mf UpdateManifest
	if err := json.NewDecoder(io.LimitReader(resp.Body, 2*1024*1024)).Decode(&mf); err != nil {
		return nil, fmt.Errorf("解析更新清单失败: %w", err)
	}

	chInfo := mf.Stable
	if channel == "beta" && mf.Beta.Version != "" {
		chInfo = mf.Beta
	}

	platKey := runtime.GOOS + "-" + runtime.GOARCH
	asset := chInfo.Assets[platKey]
	curVer := strings.TrimPrefix(version.Short(), "v")
	latestVer := strings.TrimPrefix(strings.TrimSpace(chInfo.Version), "v")

	cmp, comparable := CompareSemVer(latestVer, curVer)
	res := &UpdateCheckResult{
		Channel:        channel,
		CurrentVersion: curVer,
		LatestVersion:  latestVer,
		HasUpdate:      comparable && cmp > 0,
		PublishedAt:    chInfo.PublishedAt,
		Notes:          chInfo.Notes,
		PlatformKey:    platKey,
		Asset:          asset,
	}
	if meta, ok := ReadRollbackMeta(dataDir); ok {
		res.RollbackReady = true
		res.RollbackVersion = meta.PreviousVersion
	}
	return res, nil
}

// SpawnDetachedUpgrade launches `zp _upgrade --spec <file>` outside the panel service cgroup/process group (§10.5).
func SpawnDetachedUpgrade(plat system.Platform, spec UpgradeSpec) error {
	cfg, err := config.Load(config.ResolvePath(spec.ConfigPath))
	if err != nil {
		return err
	}
	upgDir := UpgradesDir(cfg.Paths.DataDir)
	if err := os.MkdirAll(upgDir, 0o700); err != nil {
		return err
	}
	specPath := filepath.Join(upgDir, "pending_upgrade.json")
	raw, err := json.MarshalIndent(spec, "", "  ")
	if err != nil {
		return err
	}
	if err := os.WriteFile(specPath, raw, 0o600); err != nil {
		return err
	}

	exe, err := os.Executable()
	if err != nil || exe == "" {
		exe = "/usr/local/bin/zp"
	}

	writeUpgradeStatus(cfg.Paths.DataDir, UpgradeStatusRecord{
		Status:          "running",
		TargetVersion:   spec.TargetVersion,
		PreviousVersion: version.Short(),
		Message:         "正在后台执行独立升级流程...",
	})

	// §10.5: systemd uses systemd-run --unit=zeropanel-upgrade --collect so KillMode=control-group won't kill _upgrade
	if os.Geteuid() == 0 && plat != nil && plat.Service().Name() == "systemd" {
		if systemdRun, lookErr := osexec.LookPath("systemd-run"); lookErr == nil {
			args := []string{"--unit=zeropanel-upgrade", "--collect", exe}
			if spec.ConfigPath != "" {
				args = append(args, "--config", spec.ConfigPath)
			}
			args = append(args, "_upgrade", "--spec", specPath)
			cmd := osexec.Command(systemdRun, args...)
			return cmd.Start()
		}
	}

	// OpenRC / non-systemd fallback: detach into a new session (setsid)
	var args []string
	if spec.ConfigPath != "" {
		args = append(args, "--config", spec.ConfigPath)
	}
	args = append(args, "_upgrade", "--spec", specPath)
	cmd := osexec.Command(exe, args...)
	logFile, err := os.OpenFile(filepath.Join(upgDir, "upgrade.log"), os.O_CREATE|os.O_WRONLY|os.O_APPEND, 0o600)
	if err == nil {
		cmd.Stdout = logFile
		cmd.Stderr = logFile
	}
	cmd.SysProcAttr = &syscall.SysProcAttr{Setsid: true}
	err = cmd.Start()
	if logFile != nil {
		_ = logFile.Close()
	}
	return err
}

// ExecuteUpgrade performs the §10.5 atomic self-update:
// - When a Minisign signature is provided, enforces BOTH SHA-256 and Minisign public-key verification;
// - When no Minisign signature is provided (zero-config GitHub Release), enforces HTTPS transport + mandatory SHA-256 verification;
// - Always creates a pre-upgrade SQLite VACUUM INTO snapshot + `.prev` binary backup and auto-rolls back if 30s health check fails.
func ExecuteUpgrade(ctx context.Context, plat system.Platform, spec UpgradeSpec, hooks UpgradeHooks) error {
	cfgPath := config.ResolvePath(spec.ConfigPath)
	cfg, err := config.Load(cfgPath)
	if err != nil {
		return err
	}

	targetBin := strings.TrimSpace(spec.TargetBinPath)
	if targetBin == "" {
		exe, err := os.Executable()
		if err != nil || exe == "" {
			targetBin = "/usr/local/bin/zp"
		} else {
			targetBin = exe
		}
	}
	if resolved, err := filepath.EvalSymlinks(targetBin); err == nil && resolved != "" {
		targetBin = resolved
	}

	if !spec.AllowDowngrade && strings.TrimSpace(spec.TargetVersion) != "" {
		cmp, ok := CompareSemVer(spec.TargetVersion, version.Short())
		if !ok {
			return fmt.Errorf("无法比较更新版本 (target=%q, current=%q)", spec.TargetVersion, version.Short())
		}
		if cmp < 0 {
			return fmt.Errorf("%w (target=%s < current=%s)", ErrDowngradeBlocked, spec.TargetVersion, version.Short())
		}
	}

	expectedSHA := strings.TrimSpace(spec.ExpectedSHA256)
	if expectedSHA == "" {
		return ErrHashMismatch
	}
	dlURL := strings.TrimSpace(spec.DownloadURL)
	sigText := strings.TrimSpace(spec.Minisig)

	explicitPubKey := strings.TrimSpace(spec.PubKey)
	pubKey := explicitPubKey
	if pubKey == "" {
		pubKey = version.ReleaseMinisignPubKey
	}
	if explicitPubKey != "" && sigText == "" {
		return ErrSignatureInvalid
	}
	if sigText != "" && pubKey == "" {
		return ErrSignatureInvalid
	}
	if sigText == "" && !isAllowedUnsignedDownloadURL(dlURL) {
		return ErrInsecureDownloadURL
	}

	httpCli := hooks.HTTPClient
	if httpCli == nil {
		httpCli = &http.Client{Timeout: 120 * time.Second}
	}
	healthTimeout := hooks.HealthTimeout
	if healthTimeout <= 0 {
		healthTimeout = 30 * time.Second
	}

	prevVer := version.Short()
	statusHint := "正在通过 HTTPS 下载并校验更新包 SHA-256..."
	if sigText != "" {
		statusHint = "正在下载并校验更新包 SHA-256 与 Minisign 签名..."
	}
	writeUpgradeStatus(cfg.Paths.DataDir, UpgradeStatusRecord{
		Status:          "running",
		TargetVersion:   spec.TargetVersion,
		PreviousVersion: prevVer,
		Message:         statusHint,
	})

	// 1. Download binary & resolve optional .minisig
	binBytes, err := downloadBytes(ctx, httpCli, dlURL, 64*1024*1024)
	if err != nil {
		writeUpgradeStatus(cfg.Paths.DataDir, UpgradeStatusRecord{
			Status:          "failed",
			TargetVersion:   spec.TargetVersion,
			PreviousVersion: prevVer,
			Message:         err.Error(),
		})
		return err
	}

	if strings.HasPrefix(sigText, "http://") || strings.HasPrefix(sigText, "https://") {
		if !isAllowedUnsignedDownloadURL(sigText) {
			return ErrInsecureDownloadURL
		}
		sigBytes, err := downloadBytes(ctx, httpCli, sigText, 16*1024)
		if err != nil {
			writeUpgradeStatus(cfg.Paths.DataDir, UpgradeStatusRecord{
				Status:          "failed",
				TargetVersion:   spec.TargetVersion,
				PreviousVersion: prevVer,
				Message:         "下载签名文件失败: " + err.Error(),
			})
			return err
		}
		sigText = string(sigBytes)
	}

	// 2. Verify mandatory SHA-256 (& Minisign signature when provided) BEFORE touching disk state
	sum := sha256.Sum256(binBytes)
	gotHex := hex.EncodeToString(sum[:])
	if !strings.EqualFold(gotHex, expectedSHA) {
		err := fmt.Errorf("%w: 期望 %s，实际 %s", ErrHashMismatch, expectedSHA, gotHex)
		writeUpgradeStatus(cfg.Paths.DataDir, UpgradeStatusRecord{
			Status:          "failed",
			TargetVersion:   spec.TargetVersion,
			PreviousVersion: prevVer,
			Message:         err.Error(),
		})
		return err
	}

	if sigText != "" {
		trustedComment, err := security.VerifyMinisign(binBytes, sigText, pubKey)
		if err != nil {
			sigErr := fmt.Errorf("%w: %v", ErrSignatureInvalid, err)
			writeUpgradeStatus(cfg.Paths.DataDir, UpgradeStatusRecord{
				Status:          "failed",
				TargetVersion:   spec.TargetVersion,
				PreviousVersion: prevVer,
				Message:         sigErr.Error(),
			})
			return sigErr
		}
		// Bind signed trusted comment to exact target version token to prevent downgrade/prefix-collision replay attacks.
		normTarget := strings.TrimSpace(spec.TargetVersion)
		if normTarget != "" && trustedComment != "" && !trustedCommentMatchesVersion(trustedComment, normTarget) {
			sigErr := fmt.Errorf("%w: 签名版本注释 %q 与目标版本 %q 不匹配", ErrSignatureInvalid, trustedComment, spec.TargetVersion)
			writeUpgradeStatus(cfg.Paths.DataDir, UpgradeStatusRecord{
				Status:          "failed",
				TargetVersion:   spec.TargetVersion,
				PreviousVersion: prevVer,
				Message:         sigErr.Error(),
			})
			return sigErr
		}
	}

	// 3. VACUUM INTO pre-upgrade SQLite backup (§10.5: forward-only migrations require DB backup for rollback)
	upgDir := UpgradesDir(cfg.Paths.DataDir)
	if err := os.MkdirAll(upgDir, 0o700); err != nil {
		return err
	}
	preUpgradeDB := filepath.Join(upgDir, "panel.db.pre-upgrade")
	_ = os.Remove(preUpgradeDB)
	db, err := store.Open(cfg.DBPath())
	if err != nil {
		return err
	}
	vacErr := db.VacuumInto(preUpgradeDB)
	_ = db.Close()
	if vacErr != nil {
		return fmt.Errorf("创建升级前数据库快照失败: %w", vacErr)
	}
	_ = os.Chmod(preUpgradeDB, 0o600)

	// 4. Backup current binary to <bin>.prev & atomically rename staged binary into place
	prevBin := targetBin + ".prev"
	if fileExists(targetBin) {
		if err := atomicCopyReplace(targetBin, prevBin, 0o755); err != nil {
			return fmt.Errorf("保存旧版本二进制 %s 失败: %w", prevBin, err)
		}
	}

	meta := RollbackMetadata{
		PreviousVersion:  prevVer,
		TargetVersion:    spec.TargetVersion,
		BinaryPath:       targetBin,
		PrevBinaryPath:   prevBin,
		PreUpgradeDBPath: preUpgradeDB,
		UpgradedAt:       time.Now().UTC(),
	}
	if metaBytes, err := json.MarshalIndent(meta, "", "  "); err == nil {
		_ = os.WriteFile(RollbackMetaPath(cfg.Paths.DataDir), metaBytes, 0o600)
	}

	stagedNew := targetBin + ".upgrade.new"
	if err := os.WriteFile(stagedNew, binBytes, 0o755); err != nil {
		return err
	}
	if err := os.Chmod(stagedNew, 0o755); err != nil {
		_ = os.Remove(stagedNew)
		return err
	}
	if err := os.Rename(stagedNew, targetBin); err != nil {
		_ = os.Remove(stagedNew)
		return err
	}

	// 5. Restart panel service & poll /_health on core.sock up to 30s
	restartFn := hooks.RestartService
	if restartFn == nil {
		restartFn = func() error {
			if plat != nil && plat.Service().Name() != "none" {
				return plat.Service().Restart(ServiceName)
			}
			return nil
		}
	}
	waitHealthy := hooks.WaitHealthyFunc
	if waitHealthy == nil {
		waitHealthy = func(hCtx context.Context) error {
			return pollCoreHealthy(hCtx, cfg.CoreSocketPath())
		}
	}

	restartErr := restartFn()
	var healthErr error
	if restartErr != nil {
		healthErr = restartErr
	} else {
		hCtx, cancel := context.WithTimeout(ctx, healthTimeout)
		healthErr = waitHealthy(hCtx)
		cancel()
	}

	if healthErr == nil {
		writeUpgradeStatus(cfg.Paths.DataDir, UpgradeStatusRecord{
			Status:          "success",
			TargetVersion:   spec.TargetVersion,
			PreviousVersion: prevVer,
			Message:         fmt.Sprintf("已成功升级至 v%s 并通过健康检查", spec.TargetVersion),
		})
		writeAuditBestEffort(cfg.DBPath(), spec.Actor, "panel.upgrade", spec.TargetVersion, "success", "from="+prevVer)
		return nil
	}

	// 6. Health check failed -> AUTO-ROLLBACK binary + pre-upgrade database (§10.5)
	if fileExists(prevBin) {
		_ = atomicCopyReplace(prevBin, targetBin, 0o755)
	}
	if fileExists(preUpgradeDB) {
		_ = os.Remove(cfg.DBPath() + "-wal")
		_ = os.Remove(cfg.DBPath() + "-shm")
		_ = atomicCopyReplace(preUpgradeDB, cfg.DBPath(), 0o600)
	}
	_ = restartFn()

	rbMsg := fmt.Sprintf("%v (原因: %v)", ErrUpgradeRolledBack, healthErr)
	writeUpgradeStatus(cfg.Paths.DataDir, UpgradeStatusRecord{
		Status:          "rolled_back",
		TargetVersion:   spec.TargetVersion,
		PreviousVersion: prevVer,
		Message:         rbMsg,
	})
	writeAuditBestEffort(cfg.DBPath(), spec.Actor, "panel.upgrade_auto_rollback", prevVer, "failed", healthErr.Error())
	return fmt.Errorf("%w: %v", ErrUpgradeRolledBack, healthErr)
}

// RollbackPreviousVersion manually restores <bin>.prev and pre-upgrade panel.db (§10.5 & Menu 21).
func RollbackPreviousVersion(ctx context.Context, plat system.Platform, cfgPath, actor string, hooks UpgradeHooks) (*RollbackMetadata, error) {
	cfgPath = config.ResolvePath(cfgPath)
	cfg, err := config.Load(cfgPath)
	if err != nil {
		return nil, err
	}

	meta, ok := ReadRollbackMeta(cfg.Paths.DataDir)
	if !ok {
		return nil, ErrNoRollbackSnapshot
	}

	if !fileExists(meta.PrevBinaryPath) {
		return nil, ErrNoRollbackSnapshot
	}
	if err := atomicCopyReplace(meta.PrevBinaryPath, meta.BinaryPath, 0o755); err != nil {
		return nil, fmt.Errorf("恢复上一版本二进制失败: %w", err)
	}
	if meta.PreUpgradeDBPath != "" && fileExists(meta.PreUpgradeDBPath) {
		_ = os.Remove(cfg.DBPath() + "-wal")
		_ = os.Remove(cfg.DBPath() + "-shm")
		if err := atomicCopyReplace(meta.PreUpgradeDBPath, cfg.DBPath(), 0o600); err != nil {
			return nil, fmt.Errorf("恢复升级前数据库失败: %w", err)
		}
	}

	restartFn := hooks.RestartService
	if restartFn == nil {
		restartFn = func() error {
			if plat != nil && plat.Service().Name() != "none" {
				return plat.Service().Restart(ServiceName)
			}
			return nil
		}
	}
	if err := restartFn(); err != nil {
		return nil, err
	}

	writeUpgradeStatus(cfg.Paths.DataDir, UpgradeStatusRecord{
		Status:          "rolled_back",
		TargetVersion:   meta.PreviousVersion,
		PreviousVersion: meta.TargetVersion,
		Message:         fmt.Sprintf("已手动回滚至版本 v%s", meta.PreviousVersion),
	})
	writeAuditBestEffort(cfg.DBPath(), actor, "panel.rollback", meta.PreviousVersion, "success", "from="+meta.TargetVersion)
	return meta, nil
}

func pollCoreHealthy(ctx context.Context, sockPath string) error {
	cli := ipc.NewClient(sockPath)
	ticker := time.NewTicker(400 * time.Millisecond)
	defer ticker.Stop()
	var lastErr error
	for {
		st, err := cli.Health(ctx)
		if err == nil && st.Status == "ok" {
			return nil
		}
		lastErr = err
		select {
		case <-ctx.Done():
			if lastErr != nil {
				return lastErr
			}
			return ctx.Err()
		case <-ticker.C:
		}
	}
}

func isAllowedUnsignedDownloadURL(rawURL string) bool {
	lower := strings.ToLower(strings.TrimSpace(rawURL))
	if strings.HasPrefix(lower, "https://") {
		return true
	}
	return strings.HasPrefix(lower, "http://127.0.0.1:") ||
		strings.HasPrefix(lower, "http://127.0.0.1/") ||
		strings.HasPrefix(lower, "http://localhost:") ||
		strings.HasPrefix(lower, "http://localhost/")
}

// CompareSemVer compares two semantic version strings (e.g. "0.2.0", "v0.1.7-beta.1").
// Returns -1 if a < b, 0 if a == b, +1 if a > b, and ok=false if either is not a valid semver.
func CompareSemVer(a, b string) (int, bool) {
	a, b = "v"+trimVersionPrefix(a), "v"+trimVersionPrefix(b)
	if !semver.IsValid(a) || !semver.IsValid(b) {
		return 0, false
	}
	return semver.Compare(a, b), true
}

func trimVersionPrefix(raw string) string {
	s := strings.TrimSpace(raw)
	if s != "" && (s[0] == 'v' || s[0] == 'V') {
		return s[1:]
	}
	return s
}

// trustedCommentMatchesVersion checks that trustedComment contains targetVersion as an exact token
// (e.g. "ZeroPanel v0.1.10" matches "0.1.10" but NEVER substring-matches "0.1.1").
func trustedCommentMatchesVersion(trustedComment, normTarget string) bool {
	want := trimVersionPrefix(normTarget)
	if want == "" {
		return true
	}
	tokens := strings.FieldsFunc(trustedComment, func(r rune) bool {
		return r == ' ' || r == '\t' || r == ',' || r == ';' || r == '(' || r == ')' || r == '[' || r == ']' || r == '/' || r == ':' || r == '='
	})
	for _, tok := range tokens {
		normTok := trimVersionPrefix(tok)
		if normTok == want {
			return true
		}
	}
	return false
}

func downloadBytes(ctx context.Context, cli *http.Client, url string, maxBytes int64) ([]byte, error) {
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, url, nil)
	if err != nil {
		return nil, err
	}
	resp, err := cli.Do(req)
	if err != nil {
		return nil, err
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		return nil, fmt.Errorf("下载 %s 失败 (HTTP %d)", url, resp.StatusCode)
	}
	return io.ReadAll(io.LimitReader(resp.Body, maxBytes))
}

func writeAuditBestEffort(dbPath, actor, action, target, result, detail string) {
	if actor == "" {
		actor = "system"
	}
	db, err := store.Open(dbPath)
	if err != nil {
		return
	}
	defer db.Close()
	_ = db.WriteAudit(context.Background(), actor, "127.0.0.1", action, target, result, detail)
}
