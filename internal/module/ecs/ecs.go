package ecs

import (
	"archive/zip"
	"bytes"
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
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/NotPeppa/ZeroPanel/internal/config"
	"github.com/NotPeppa/ZeroPanel/internal/ipc"
	"github.com/NotPeppa/ZeroPanel/internal/store"
	"github.com/NotPeppa/ZeroPanel/internal/system"
	"github.com/NotPeppa/ZeroPanel/internal/task"
)

const (
	maxRetainedReports  = 30
	maxZipDownloadBytes = 64 * 1024 * 1024
	maxExtractedBytes   = 96 * 1024 * 1024
	maxRawReportBytes   = 2 * 1024 * 1024

	nt3HandshakeTripThreshold = 3
	nt3HandshakeGraceTimeout  = 12 * time.Second
	nt3SingleLocTimeout       = 75 * time.Second
	nt3AllLocTimeout          = 150 * time.Second

	githubReleaseBase = "https://github.com/oneclickvirt/ecs/releases/latest/download"
	cdnReleaseBase    = "https://cdn.spiritlhl.net/https://github.com/oneclickvirt/ecs/releases/latest/download"
)

type RunOptions struct {
	Preset       string `json:"preset"`        // quick | full | network | hardware | custom
	Basic        bool   `json:"basic"`         // -basic
	CPU          bool   `json:"cpu"`           // -cpu
	CPUMethod    string `json:"cpu_method"`    // sysbench | geekbench
	CPUThread    string `json:"cpu_thread"`    // multi | single
	Memory       bool   `json:"memory"`        // -memory
	MemoryMethod string `json:"memory_method"` // stream | sysbench | dd
	Disk         bool   `json:"disk"`          // -disk
	DiskMethod   string `json:"disk_method"`   // fio | dd
	DiskPath     string `json:"disk_path"`     // optional -diskp
	Unlock       bool   `json:"ut"`            // -ut
	IPVersion    string `json:"ip_version"`    // auto | ipv4 | ipv6
	Security     bool   `json:"security"`      // -security
	Email        bool   `json:"email"`         // -email
	Backtrace    bool   `json:"backtrace"`     // -backtrace
	NT3          bool   `json:"nt3"`           // -nt3
	NT3Location  string `json:"nt3_location"`  // GZ | SH | BJ | CD | ALL
	NT3Type      string `json:"nt3_type"`      // ipv4 | ipv6 | both
	Speed        bool   `json:"speed"`         // -speed
	SpeedNum     int    `json:"sp_num"`        // -spnum
	Ping         bool   `json:"ping"`          // -ping
	UploadShare  bool   `json:"upload"`        // -upload (default false for privacy)
}

type FullReportView struct {
	store.ECSReportBrief
	Options   RunOptions     `json:"options"`
	Analysis  ReportAnalysis `json:"analysis"`
	RawOutput string         `json:"raw_output"`
}

type Module struct {
	plat  system.Platform
	cfg   *config.Config
	store *store.Store
	tasks *task.Manager

	runMu        sync.Mutex
	activeTaskID string
	cancelActive context.CancelFunc
}

func New(plat system.Platform, cfg *config.Config, st *store.Store, tasks *task.Manager) *Module {
	return &Module{
		plat:  plat,
		cfg:   cfg,
		store: st,
		tasks: tasks,
	}
}

func (m *Module) ID() string                                { return "ecs" }
func (m *Module) Name() string                              { return "融合怪主机综合测评 (goecs)" }
func (m *Module) Available(p system.Platform) (bool, string) { return true, "" }
func (m *Module) Start(ctx context.Context) error           { return nil }
func (m *Module) Stop(ctx context.Context) error {
	m.runMu.Lock()
	if m.cancelActive != nil {
		m.cancelActive()
	}
	m.runMu.Unlock()
	return nil
}

func (m *Module) Register(mux *http.ServeMux) {
	mux.HandleFunc("GET /api/v1/nodes/{node}/ecs/status", m.handleStatus)
	mux.HandleFunc("POST /api/v1/nodes/{node}/ecs/install", m.handleInstall)
	mux.HandleFunc("DELETE /api/v1/nodes/{node}/ecs", m.handleUninstall)
	mux.HandleFunc("POST /api/v1/nodes/{node}/ecs/run", m.handleRun)
	mux.HandleFunc("POST /api/v1/nodes/{node}/ecs/cancel", m.handleCancel)
	mux.HandleFunc("POST /api/v1/nodes/{node}/ecs/analyze", m.handleAnalyzeExternal)
	mux.HandleFunc("GET /api/v1/nodes/{node}/ecs/reports/{id}", m.handleGetReport)
	mux.HandleFunc("DELETE /api/v1/nodes/{node}/ecs/reports/{id}", m.handleDeleteReport)
}

func managedBinPath(cfg *config.Config) string {
	base := "/var/lib/zeropanel"
	if cfg != nil && cfg.Paths.DataDir != "" {
		base = cfg.Paths.DataDir
	}
	return filepath.Join(base, "plugins", "ecs", "bin", "goecs")
}

// LookupBin locates an installed goecs binary in ZeroPanel's managed plugin directory or system PATH.
func LookupBin(cfg *config.Config) (string, bool) {
	managed := managedBinPath(cfg)
	if st, err := os.Stat(managed); err == nil && !st.IsDir() {
		return managed, true
	}
	for _, p := range []string{"/usr/local/bin/goecs", "/usr/bin/goecs"} {
		if st, err := os.Stat(p); err == nil && !st.IsDir() {
			return p, true
		}
	}
	if p, err := osexec.LookPath("goecs"); err == nil && p != "" {
		return p, true
	}
	return "", false
}

// IsInstalled provides a fast probe for PluginStore and dynamic sidebar lighting.
func IsInstalled(cfg *config.Config) bool {
	_, ok := LookupBin(cfg)
	return ok
}

func resolveReleaseAsset() (assetName, target string, supported bool) {
	goos := runtime.GOOS
	goarch := runtime.GOARCH
	switch goos {
	case "linux", "darwin", "freebsd":
	default:
		return "", goos + "_" + goarch, false
	}
	switch goarch {
	case "amd64", "arm64", "386", "arm":
	default:
		return "", goos + "_" + goarch, false
	}
	target = goos + "_" + goarch
	return fmt.Sprintf("goecs_%s_%s.zip", goos, goarch), target, true
}

func probeVersion(binPath string) string {
	if binPath == "" {
		return ""
	}
	ctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
	defer cancel()
	out, err := osexec.CommandContext(ctx, binPath, "-v").CombinedOutput()
	if err != nil && len(out) == 0 {
		return ""
	}
	ver := strings.TrimSpace(CleanTerminalOutput(string(out)))
	if idx := strings.IndexByte(ver, '\n'); idx >= 0 {
		ver = strings.TrimSpace(ver[:idx])
	}
	ver = strings.TrimPrefix(strings.ToLower(ver), "goecs ")
	ver = strings.TrimPrefix(ver, "version ")
	ver = strings.TrimSpace(ver)
	if len(ver) > 32 {
		ver = ver[:32]
	}
	return ver
}

func (m *Module) handleStatus(w http.ResponseWriter, r *http.Request) {
	ctx := r.Context()
	binPath, installed := LookupBin(m.cfg)
	_, target, supported := resolveReleaseAsset()
	ver := ""
	if installed {
		ver = probeVersion(binPath)
	}

	m.runMu.Lock()
	activeID := m.activeTaskID
	running := activeID != ""
	m.runMu.Unlock()

	var reports []store.ECSReportBrief
	var latestView *FullReportView
	if m.store != nil {
		reports, _ = m.store.ListECSReports(ctx, maxRetainedReports)
		if latestRec, err := m.store.GetLatestECSReport(ctx); err == nil && latestRec != nil {
			v := buildFullReportView(*latestRec)
			latestView = &v
		}
	}
	if reports == nil {
		reports = []store.ECSReportBrief{}
	}

	writeJSON(w, http.StatusOK, map[string]any{
		"installed":      installed,
		"version":        ver,
		"bin_path":       binPath,
		"arch_target":    target,
		"supported":      supported,
		"running":        running,
		"active_task_id": activeID,
		"reports":        reports,
		"latest_report":  latestView,
	})
}

func (m *Module) handleInstall(w http.ResponseWriter, r *http.Request) {
	assetName, target, supported := resolveReleaseAsset()
	if !supported {
		writeErr(w, http.StatusBadRequest, "UNSUPPORTED_ARCH", "当前系统架构暂不支持预编译 goecs 二进制: "+target, nil)
		return
	}

	var req struct {
		Mirror string `json:"mirror"` // auto | github | cdn
	}
	_ = json.NewDecoder(http.MaxBytesReader(w, r.Body, 4096)).Decode(&req)
	mirrorMode := strings.ToLower(strings.TrimSpace(req.Mirror))
	if mirrorMode == "" {
		mirrorMode = "auto"
	}

	actor, ip := actorFromRequest(r)
	tRec, err := m.tasks.Submit(r.Context(), "ecs.install", "plugin", actor, func(bgCtx context.Context, logOut io.Writer, setProgress func(int)) error {
		destPath := managedBinPath(m.cfg)
		if err := os.MkdirAll(filepath.Dir(destPath), 0o755); err != nil {
			return fmt.Errorf("创建插件目录失败: %w", err)
		}

		fmt.Fprintf(logOut, ">>> 准备安装融合怪测评引擎 (oneclickvirt/ecs · %s)\n", assetName)
		setProgress(15)

		bases := []string{githubReleaseBase, cdnReleaseBase}
		if mirrorMode == "cdn" {
			bases = []string{cdnReleaseBase, githubReleaseBase}
		} else if mirrorMode == "github" {
			bases = []string{githubReleaseBase}
		}

		var zipBytes []byte
		var expectedSHA256 string
		var lastErr error

		for i, base := range bases {
			expectedSHA256 = ""
			zipURL := base + "/" + assetName
			sumURL := base + "/checksums.txt"
			fmt.Fprintf(logOut, ">>> [源 %d/%d] 正在获取校验清单: %s\n", i+1, len(bases), sumURL)
			if sumText, err := fetchURLString(bgCtx, sumURL, 15*time.Second); err == nil {
				expectedSHA256 = parseChecksumForAsset(sumText, assetName)
				if expectedSHA256 != "" {
					fmt.Fprintf(logOut, "    已匹配官方 SHA-256 指纹: %s...\n", expectedSHA256[:16])
				}
			}
			if expectedSHA256 == "" {
				lastErr = fmt.Errorf("无法获取 %s 的有效 SHA-256 校验值，出于安全策略拒绝无校验安装", assetName)
				fmt.Fprintf(logOut, "    %v，尝试备用镜像...\n", lastErr)
				continue
			}

			fmt.Fprintf(logOut, ">>> [源 %d/%d] 正在下载预编译包: %s\n", i+1, len(bases), zipURL)
			setProgress(35 + i*20)
			data, err := fetchURLBytes(bgCtx, zipURL, 120*time.Second, maxZipDownloadBytes)
			if err != nil {
				lastErr = err
				fmt.Fprintf(logOut, "    下载失败 (%v)，尝试备用镜像...\n", err)
				continue
			}

			sum := sha256.Sum256(data)
			actual := hex.EncodeToString(sum[:])
			if !strings.EqualFold(actual, expectedSHA256) {
				lastErr = fmt.Errorf("SHA-256 校验不匹配: 期望 %s, 实际 %s", expectedSHA256, actual)
				fmt.Fprintf(logOut, "    %v\n", lastErr)
				continue
			}
			fmt.Fprintf(logOut, "    ✓ SHA-256 完整性校验通过\n")
			zipBytes = data
			break
		}

		if len(zipBytes) == 0 {
			return fmt.Errorf("下载 goecs 失败: %w", lastErr)
		}

		setProgress(75)
		fmt.Fprintf(logOut, ">>> 正在解压并写入可执行文件: %s\n", destPath)
		if err := extractGoECSFromZip(zipBytes, destPath); err != nil {
			return err
		}

		if os.Geteuid() == 0 {
			_ = os.Remove("/usr/local/bin/goecs")
			_ = os.Symlink(destPath, "/usr/local/bin/goecs")
		}

		ver := probeVersion(destPath)
		setProgress(100)
		fmt.Fprintf(logOut, ">>> 融合怪测评插件安装完成 (版本: %s)\n", defaultStr(ver, "latest"))
		if m.store != nil {
			_ = m.store.WriteAudit(context.Background(), actor, ip, "ecs.install", destPath, "success", ver)
		}
		return nil
	})
	if err != nil {
		writeErr(w, http.StatusInternalServerError, "TASK_SUBMIT_FAILED", err.Error(), nil)
		return
	}
	writeJSON(w, http.StatusAccepted, map[string]any{"task_id": tRec.ID})
}

func (m *Module) handleUninstall(w http.ResponseWriter, r *http.Request) {
	m.runMu.Lock()
	running := m.activeTaskID != ""
	m.runMu.Unlock()
	if running {
		writeErr(w, http.StatusConflict, "ECS_RUNNING", "当前正在执行主机测评任务，请先中止或等待完成后再卸载", nil)
		return
	}

	purgeReports := r.URL.Query().Get("purge") == "true"
	actor, ip := actorFromRequest(r)
	tRec, err := m.tasks.Submit(r.Context(), "ecs.uninstall", "plugin", actor, func(bgCtx context.Context, logOut io.Writer, setProgress func(int)) error {
		setProgress(30)
		dest := managedBinPath(m.cfg)
		fmt.Fprintf(logOut, ">>> 正在移除 goecs 二进制文件...\n")
		_ = os.Remove(dest)
		if os.Geteuid() == 0 {
			if linkTarget, err := os.Readlink("/usr/local/bin/goecs"); err == nil && linkTarget == dest {
				_ = os.Remove("/usr/local/bin/goecs")
			}
		}
		if purgeReports && m.store != nil {
			fmt.Fprintf(logOut, ">>> 正在清理历史测评报告记录...\n")
			_ = m.store.ClearECSReports(bgCtx)
		}
		setProgress(100)
		fmt.Fprintf(logOut, ">>> 融合怪测评插件已卸载完成\n")
		if m.store != nil {
			_ = m.store.WriteAudit(context.Background(), actor, ip, "ecs.uninstall", "goecs", "success", fmt.Sprintf("purge=%v", purgeReports))
		}
		return nil
	})
	if err != nil {
		writeErr(w, http.StatusInternalServerError, "TASK_SUBMIT_FAILED", err.Error(), nil)
		return
	}
	writeJSON(w, http.StatusAccepted, map[string]any{"task_id": tRec.ID})
}

func normalizeRunOptions(in RunOptions) RunOptions {
	preset := strings.ToLower(strings.TrimSpace(in.Preset))
	switch preset {
	case "quick":
		return RunOptions{
			Preset:       "quick",
			Basic:        true,
			CPU:          true,
			CPUMethod:    "sysbench",
			CPUThread:    "multi",
			Memory:       true,
			MemoryMethod: "dd",
			Disk:         true,
			DiskMethod:   "dd",
			Unlock:       true,
			IPVersion:    "auto",
			Security:     true,
			Email:        true,
			Backtrace:    true,
			NT3:          false,
			NT3Location:  "GZ",
			NT3Type:      "ipv4",
			Speed:        false,
			SpeedNum:     1,
			Ping:         false,
			UploadShare:  in.UploadShare,
		}
	case "full":
		return RunOptions{
			Preset:       "full",
			Basic:        true,
			CPU:          true,
			CPUMethod:    "sysbench",
			CPUThread:    "multi",
			Memory:       true,
			MemoryMethod: "stream",
			Disk:         true,
			DiskMethod:   "fio",
			Unlock:       true,
			IPVersion:    "auto",
			Security:     true,
			Email:        true,
			Backtrace:    true,
			NT3:          true,
			NT3Location:  defaultEnum(in.NT3Location, []string{"GZ", "SH", "BJ", "CD", "ALL"}, "GZ"),
			NT3Type:      defaultEnum(in.NT3Type, []string{"ipv4", "ipv6", "both"}, "ipv4"),
			Speed:        true,
			SpeedNum:     clampInt(defaultInt(in.SpeedNum, 2), 1, 4),
			Ping:         true,
			UploadShare:  in.UploadShare,
		}
	case "network":
		return RunOptions{
			Preset:       "network",
			Basic:        true,
			CPU:          false,
			CPUMethod:    "sysbench",
			CPUThread:    "multi",
			Memory:       false,
			MemoryMethod: "stream",
			Disk:         false,
			DiskMethod:   "fio",
			Unlock:       true,
			IPVersion:    defaultEnum(in.IPVersion, []string{"auto", "ipv4", "ipv6"}, "auto"),
			Security:     true,
			Email:        true,
			Backtrace:    true,
			NT3:          true,
			NT3Location:  defaultEnum(in.NT3Location, []string{"GZ", "SH", "BJ", "CD", "ALL"}, "ALL"),
			NT3Type:      defaultEnum(in.NT3Type, []string{"ipv4", "ipv6", "both"}, "ipv4"),
			Speed:        true,
			SpeedNum:     clampInt(defaultInt(in.SpeedNum, 2), 1, 4),
			Ping:         true,
			UploadShare:  in.UploadShare,
		}
	case "hardware":
		return RunOptions{
			Preset:       "hardware",
			Basic:        true,
			CPU:          true,
			CPUMethod:    defaultEnum(in.CPUMethod, []string{"sysbench", "geekbench"}, "sysbench"),
			CPUThread:    defaultEnum(in.CPUThread, []string{"multi", "single"}, "multi"),
			Memory:       true,
			MemoryMethod: defaultEnum(in.MemoryMethod, []string{"stream", "sysbench", "dd"}, "stream"),
			Disk:         true,
			DiskMethod:   defaultEnum(in.DiskMethod, []string{"fio", "dd"}, "fio"),
			Unlock:       false,
			IPVersion:    "auto",
			Security:     false,
			Email:        false,
			Backtrace:    false,
			NT3:          false,
			NT3Location:  "GZ",
			NT3Type:      "ipv4",
			Speed:        false,
			SpeedNum:     1,
			Ping:         false,
			UploadShare:  in.UploadShare,
		}
	default:
		out := in
		out.Preset = "custom"
		out.CPUMethod = defaultEnum(in.CPUMethod, []string{"sysbench", "geekbench"}, "sysbench")
		out.CPUThread = defaultEnum(in.CPUThread, []string{"multi", "single"}, "multi")
		out.MemoryMethod = defaultEnum(in.MemoryMethod, []string{"stream", "sysbench", "dd"}, "stream")
		out.DiskMethod = defaultEnum(in.DiskMethod, []string{"fio", "dd"}, "fio")
		out.IPVersion = defaultEnum(in.IPVersion, []string{"auto", "ipv4", "ipv6"}, "auto")
		out.NT3Location = defaultEnum(strings.ToUpper(in.NT3Location), []string{"GZ", "SH", "BJ", "CD", "ALL"}, "GZ")
		out.NT3Type = defaultEnum(in.NT3Type, []string{"ipv4", "ipv6", "both"}, "ipv4")
		out.SpeedNum = clampInt(defaultInt(in.SpeedNum, 2), 1, 4)
		return out
	}
}

func helpSupportsFlag(helpText, flagName string) bool {
	if len(helpText) == 0 {
		return true
	}
	clean := ansiEscapeRe.ReplaceAllString(helpText, "")
	clean = strings.ReplaceAll(clean, "\r\n", "\n")
	needle := "-" + flagName
	for offset := 0; offset < len(clean); {
		idx := strings.Index(clean[offset:], needle)
		if idx < 0 {
			return false
		}
		pos := offset + idx
		prefixOK := pos == 0
		if !prefixOK {
			prev := clean[pos-1]
			if prev == ' ' || prev == '\t' || prev == '\n' || prev == ',' {
				prefixOK = true
			} else if prev == '-' && (pos-1 == 0 || clean[pos-2] == ' ' || clean[pos-2] == '\t' || clean[pos-2] == '\n' || clean[pos-2] == ',') {
				prefixOK = true
			}
		}
		end := pos + len(needle)
		suffixOK := end == len(clean)
		if !suffixOK {
			next := clean[end]
			suffixOK = next == ' ' || next == '\t' || next == '\n' || next == ',' || next == '=' || next == '\r'
		}
		if prefixOK && suffixOK {
			return true
		}
		offset = pos + 1
	}
	return false
}

func probeHelpText(binPath string) string {
	hCtx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
	defer cancel()
	helpOut, _ := osexec.CommandContext(hCtx, binPath, "-h").CombinedOutput()
	return string(helpOut)
}

func buildSupportedCLIArgs(binPath string, opt RunOptions) []string {
	return buildSupportedCLIArgsFromHelp(probeHelpText(binPath), opt)
}

func buildSupportedCLIArgsFromHelp(helpText string, opt RunOptions) []string {
	supports := func(flagName string) bool {
		return helpSupportsFlag(helpText, flagName)
	}

	var args []string
	addBool := func(flag string, val bool) {
		if supports(flag) {
			args = append(args, fmt.Sprintf("-%s=%t", flag, val))
		}
	}
	addStr := func(flag, val string) {
		if val != "" && supports(flag) {
			args = append(args, fmt.Sprintf("-%s=%s", flag, val))
		}
	}

	addBool("menu", false)
	addStr("l", "zh")
	addBool("log", false)
	addBool("upload", opt.UploadShare)

	addBool("basic", opt.Basic)
	addBool("cpu", opt.CPU)
	if opt.CPU {
		addStr("cpum", opt.CPUMethod)
		addStr("cput", opt.CPUThread)
	}
	addBool("memory", opt.Memory)
	if opt.Memory {
		addStr("memorym", opt.MemoryMethod)
	}
	addBool("disk", opt.Disk)
	if opt.Disk {
		addStr("diskm", opt.DiskMethod)
		if opt.DiskPath != "" && filepath.IsAbs(opt.DiskPath) {
			addStr("diskp", opt.DiskPath)
		}
	}
	addBool("ut", opt.Unlock)
	if opt.Unlock {
		addStr("utipver", opt.IPVersion)
	}
	addBool("security", opt.Security)
	addBool("email", opt.Email)
	addBool("backtrace", opt.Backtrace)
	addBool("nt3", opt.NT3)
	if opt.NT3 {
		addStr("nt3loc", opt.NT3Location)
		addStr("nt3t", opt.NT3Type)
	}
	addBool("speed", opt.Speed)
	if opt.Speed && supports("spnum") {
		args = append(args, fmt.Sprintf("-spnum=%d", opt.SpeedNum))
	}
	addBool("ping", opt.Ping)
	return args
}

func (m *Module) handleRun(w http.ResponseWriter, r *http.Request) {
	binPath, installed := LookupBin(m.cfg)
	if !installed {
		writeErr(w, http.StatusBadRequest, "ECS_NOT_INSTALLED", "尚未安装融合怪测评引擎，请先点击一键安装", nil)
		return
	}

	var rawReq RunOptions
	_ = json.NewDecoder(http.MaxBytesReader(w, r.Body, 16384)).Decode(&rawReq)
	opt := normalizeRunOptions(rawReq)
	if !opt.Basic && !opt.CPU && !opt.Memory && !opt.Disk && !opt.Unlock && !opt.Security && !opt.Email && !opt.Backtrace && !opt.NT3 && !opt.Speed && !opt.Ping {
		writeErr(w, http.StatusBadRequest, "EMPTY_TEST_SELECTION", "请至少勾选一项测评模块", nil)
		return
	}

	m.runMu.Lock()
	if m.activeTaskID != "" {
		active := m.activeTaskID
		m.runMu.Unlock()
		writeErr(w, http.StatusConflict, "ECS_ALREADY_RUNNING", "当前已有正在执行的融合怪测评任务", map[string]any{
			"task_id": active,
		})
		return
	}
	// Reserve slot temporarily before task ID is returned
	m.activeTaskID = "starting"
	m.runMu.Unlock()

	actor, ip := actorFromRequest(r)
	tRec, err := m.tasks.Submit(r.Context(), "ecs.run."+opt.Preset, "benchmark", actor, func(bgCtx context.Context, logOut io.Writer, setProgress func(int)) error {
		runCtx, cancel := context.WithTimeout(bgCtx, 25*time.Minute)
		m.runMu.Lock()
		m.cancelActive = cancel
		m.runMu.Unlock()

		defer func() {
			cancel()
			m.runMu.Lock()
			m.activeTaskID = ""
			m.cancelActive = nil
			m.runMu.Unlock()
		}()

		workDir, err := os.MkdirTemp("", "zp-ecs-bench-*")
		if err != nil {
			return fmt.Errorf("创建临时压测目录失败: %w", err)
		}
		defer os.RemoveAll(workDir)

		startedAt := time.Now()
		rawCaptured, runErr := m.runGoECSBenchmark(runCtx, binPath, opt, workDir, logOut, setProgress)
		durationSec := maxInt(1, int(time.Since(startedAt).Seconds()))

		if errors.Is(runCtx.Err(), context.Canceled) {
			fmt.Fprintf(logOut, "\n>>> 测评任务已被用户手动中止（已清理临时文件）\n")
			return fmt.Errorf("测评任务已手动中止")
		}
		if runErr != nil {
			return runErr
		}

		setProgress(94)
		fmt.Fprintf(logOut, "\n>>> 测评执行完毕（耗时 %ds），正在生成 ZeroPanel 多维诊断解读报告...\n", durationSec)

		analysis := AnalyzeReport(rawCaptured)
		cleanedOut := CleanTerminalOutput(rawCaptured)
		optBytes, _ := json.Marshal(opt)
		analysisBytes, _ := json.Marshal(analysis)

		if m.store != nil {
			saved, saveErr := m.store.CreateECSReport(context.Background(), &store.ECSReportRecord{
				ECSReportBrief: store.ECSReportBrief{
					Preset:       opt.Preset,
					OptionsJSON:  string(optBytes),
					DurationSec:  durationSec,
					OverallScore: analysis.OverallScore,
					Grade:        analysis.Grade,
					Headline:     analysis.Headline,
					ShareURL:     analysis.ShareURL,
				},
				AnalysisJSON: string(analysisBytes),
				RawOutput:    cleanedOut,
			}, maxRetainedReports)
			if saveErr == nil && saved != nil {
				fmt.Fprintf(logOut, ">>> 报告 #%d 已归档：综合评分 %d (%s 级) — %s\n", saved.ID, analysis.OverallScore, analysis.Grade, analysis.Headline)
			}
			_ = m.store.WriteAudit(context.Background(), actor, ip, "ecs.run", opt.Preset, "success", fmt.Sprintf("score=%d grade=%s dur=%ds", analysis.OverallScore, analysis.Grade, durationSec))
		}
		setProgress(100)
		return nil
	})
	if err != nil {
		m.runMu.Lock()
		m.activeTaskID = ""
		m.runMu.Unlock()
		writeErr(w, http.StatusInternalServerError, "TASK_SUBMIT_FAILED", err.Error(), nil)
		return
	}

	m.runMu.Lock()
	if m.activeTaskID == "starting" {
		m.activeTaskID = tRec.ID
	}
	m.runMu.Unlock()

	writeJSON(w, http.StatusAccepted, map[string]any{"task_id": tRec.ID})
}

func (m *Module) handleCancel(w http.ResponseWriter, r *http.Request) {
	m.runMu.Lock()
	cancel := m.cancelActive
	activeID := m.activeTaskID
	m.runMu.Unlock()

	if cancel == nil || activeID == "" {
		writeJSON(w, http.StatusOK, map[string]any{"cancelled": false})
		return
	}
	cancel()
	writeJSON(w, http.StatusOK, map[string]any{"cancelled": true, "task_id": activeID})
}

func (m *Module) handleAnalyzeExternal(w http.ResponseWriter, r *http.Request) {
	var req struct {
		RawOutput string `json:"raw_output"`
		Save      bool   `json:"save"`
	}
	if err := json.NewDecoder(http.MaxBytesReader(w, r.Body, maxRawReportBytes)).Decode(&req); err != nil {
		writeErr(w, http.StatusBadRequest, "INVALID_JSON", "请求内容无效或超出 2MB 限制", nil)
		return
	}
	if len(strings.TrimSpace(req.RawOutput)) < 20 {
		writeErr(w, http.StatusBadRequest, "EMPTY_REPORT", "请粘贴有效的融合怪 (goecs / ecs.sh) 终端测评结果文本", nil)
		return
	}

	cleaned := CleanTerminalOutput(req.RawOutput)
	analysis := AnalyzeReport(cleaned)

	var savedView *FullReportView
	if req.Save && m.store != nil {
		analysisBytes, _ := json.Marshal(analysis)
		rec, err := m.store.CreateECSReport(r.Context(), &store.ECSReportRecord{
			ECSReportBrief: store.ECSReportBrief{
				Preset:       "import",
				OptionsJSON:  `{"preset":"import"}`,
				DurationSec:  analysis.ElapsedSec,
				OverallScore: analysis.OverallScore,
				Grade:        analysis.Grade,
				Headline:     analysis.Headline,
				ShareURL:     analysis.ShareURL,
			},
			AnalysisJSON: string(analysisBytes),
			RawOutput:    cleaned,
		}, maxRetainedReports)
		if err == nil && rec != nil {
			v := buildFullReportView(*rec)
			savedView = &v
		}
	}

	writeJSON(w, http.StatusOK, map[string]any{
		"analysis":   analysis,
		"raw_output": cleaned,
		"saved":      savedView,
	})
}

func (m *Module) handleGetReport(w http.ResponseWriter, r *http.Request) {
	id, err := strconv.ParseInt(r.PathValue("id"), 10, 64)
	if err != nil || id <= 0 {
		writeErr(w, http.StatusBadRequest, "INVALID_ID", "报告 ID 无效", nil)
		return
	}
	rec, err := m.store.GetECSReport(r.Context(), id)
	if err != nil {
		writeErr(w, http.StatusNotFound, "REPORT_NOT_FOUND", "测评报告不存在", nil)
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"report": buildFullReportView(*rec)})
}

func (m *Module) handleDeleteReport(w http.ResponseWriter, r *http.Request) {
	id, err := strconv.ParseInt(r.PathValue("id"), 10, 64)
	if err != nil || id <= 0 {
		writeErr(w, http.StatusBadRequest, "INVALID_ID", "报告 ID 无效", nil)
		return
	}
	if err := m.store.DeleteECSReport(r.Context(), id); err != nil {
		writeErr(w, http.StatusNotFound, "REPORT_NOT_FOUND", "测评报告不存在", nil)
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"deleted": true})
}

func buildFullReportView(rec store.ECSReportRecord) FullReportView {
	var opt RunOptions
	_ = json.Unmarshal([]byte(rec.OptionsJSON), &opt)

	var analysis ReportAnalysis
	if rec.RawOutput != "" {
		// Always re-evaluate from raw output so existing historical reports benefit from latest analyzer rules.
		analysis = AnalyzeReport(rec.RawOutput)
		rec.Headline = analysis.Headline
		rec.OverallScore = analysis.OverallScore
		rec.Grade = analysis.Grade
		if rec.DurationSec == 0 && analysis.ElapsedSec > 0 {
			rec.DurationSec = analysis.ElapsedSec
		}
	} else if rec.AnalysisJSON != "" {
		_ = json.Unmarshal([]byte(rec.AnalysisJSON), &analysis)
	}
	return FullReportView{
		ECSReportBrief: rec.ECSReportBrief,
		Options:        opt,
		Analysis:       analysis,
		RawOutput:      rec.RawOutput,
	}
}

// --- Benchmark Stage Runner & Live Output Sanitizer ---

func hasNonNT3Modules(opt RunOptions) bool {
	return opt.Basic || opt.CPU || opt.Memory || opt.Disk || opt.Unlock ||
		opt.Security || opt.Email || opt.Backtrace || opt.Speed || opt.Ping
}

func (m *Module) runGoECSBenchmark(
	runCtx context.Context,
	binPath string,
	opt RunOptions,
	workDir string,
	logOut io.Writer,
	setProgress func(int),
) (string, error) {
	helpText := probeHelpText(binPath)
	hasMain := hasNonNT3Modules(opt)

	var combined strings.Builder
	if hasMain {
		mainOpt := opt
		mainOpt.NT3 = false
		mainArgs := buildSupportedCLIArgsFromHelp(helpText, mainOpt)
		fmt.Fprintf(logOut, ">>> 启动融合怪主机综合测评 (模式: %s)\n", opt.Preset)
		if opt.NT3 {
			fmt.Fprintf(logOut, ">>> [阶段 1/2] 主体测评参数: goecs %s\n\n", strings.Join(mainArgs, " "))
		} else {
			fmt.Fprintf(logOut, ">>> 执行参数: goecs %s\n\n", strings.Join(mainArgs, " "))
		}
		setProgress(8)

		stream := newLiveStreamCollector(logOut, setProgress, liveStreamOptions{})
		runErr := executeGoECS(runCtx, binPath, workDir, mainArgs, nil, stream)
		mainOut := stream.CapturedString()
		if errors.Is(runCtx.Err(), context.Canceled) {
			return "", runCtx.Err()
		}
		if runErr != nil && len(strings.TrimSpace(mainOut)) < 64 {
			return "", fmt.Errorf("goecs 执行异常退出: %w", runErr)
		}
		combined.WriteString(mainOut)
	}

	if opt.NT3 && runCtx.Err() == nil {
		if hasMain {
			fmt.Fprintf(logOut, "\n>>> [阶段 2/2] 启动三网详细回程路由 (NT3 · %s/%s，带 WebSocket 握手熔断保护)\n", opt.NT3Location, opt.NT3Type)
			setProgress(86)
		} else {
			fmt.Fprintf(logOut, ">>> 启动三网详细回程路由专项测评 (NT3 · %s/%s)\n", opt.NT3Location, opt.NT3Type)
			setProgress(15)
		}
		nt3Out, nt3Tripped, nt3Err := runIsolatedNT3(runCtx, binPath, helpText, opt, workDir, logOut, setProgress, nt3HandshakeGraceTimeout)
		if errors.Is(runCtx.Err(), context.Canceled) {
			return "", runCtx.Err()
		}
		if nt3Err == nil && len(strings.TrimSpace(nt3Out)) > 0 {
			trimmed := trimGoECSStageHeader(nt3Out)
			if trimmed != "" {
				if combined.Len() > 0 {
					combined.WriteString("\n\n")
				}
				combined.WriteString(trimmed)
			}
		} else if !hasMain {
			if nt3Tripped {
				return "", fmt.Errorf("NextTrace 远端地理库接口 WebSocket 握手被拒 (websocket: bad handshake)，通常因当前节点 IP 被 Cloudflare/LeoMoeAPI 限流或网络阻断；请改用「上游回程快速识别 (backtrace)」或关闭「三网详细回程路由 (NT3)」")
			}
			if nt3Err != nil {
				return "", fmt.Errorf("三网详细回程路由 (NT3) 执行失败: %w", nt3Err)
			}
		} else {
			if nt3Tripped {
				fmt.Fprintf(logOut, ">>> [已自动降级] NextTrace 远端地理库 (LeoMoeAPI) WebSocket 握手持续被拒 (websocket: bad handshake)，已跳过 NT3 详细路由以防卡死，其余测评结果及快速回程识别已完整保留。\n")
			} else if errors.Is(nt3Err, context.DeadlineExceeded) {
				fmt.Fprintf(logOut, ">>> [已自动降级] 三网详细回程路由 (NT3) 等待超时，已自动跳过并保留主体测评结果。\n")
			} else if nt3Err != nil {
				fmt.Fprintf(logOut, ">>> [已自动降级] 三网详细回程路由 (NT3) 未能完成 (%v)，已自动跳过并保留主体测评结果。\n", nt3Err)
			}
		}
	}

	return combined.String(), nil
}

func runIsolatedNT3(
	parentCtx context.Context,
	binPath string,
	helpText string,
	opt RunOptions,
	workDir string,
	logOut io.Writer,
	setProgress func(int),
	graceTimeout time.Duration,
) (output string, handshakeTripped bool, err error) {
	nt3Opt := RunOptions{
		Preset:      "custom",
		NT3:         true,
		NT3Location: opt.NT3Location,
		NT3Type:     opt.NT3Type,
		UploadShare: false,
	}
	nt3Args := buildSupportedCLIArgsFromHelp(helpText, nt3Opt)
	timeout := nt3SingleLocTimeout
	if strings.EqualFold(opt.NT3Location, "ALL") {
		timeout = nt3AllLocTimeout
	}

	attempt := func(extraEnv []string) (string, bool, error) {
		subCtx, cancel := context.WithTimeout(parentCtx, timeout)
		defer cancel()

		stream := newLiveStreamCollector(logOut, setProgress, liveStreamOptions{
			maxWSHandshakeErrs: nt3HandshakeTripThreshold,
			wsGraceTimeout:     graceTimeout,
			onWSHandshakeTrip:  cancel,
		})
		runErr := executeGoECS(subCtx, binPath, workDir, nt3Args, extraEnv, stream)
		out := stream.CapturedString()
		tripped := stream.TrippedHandshake()
		if !tripped && stream.WSHandshakeErrors() > 0 && !hasSubstantiveNT3Output(out) {
			tripped = true
		}
		if tripped {
			return out, true, fmt.Errorf("websocket: bad handshake")
		}
		if errors.Is(subCtx.Err(), context.DeadlineExceeded) && parentCtx.Err() == nil {
			return out, false, context.DeadlineExceeded
		}
		return out, false, runErr
	}

	out, tripped, runErr := attempt(nil)
	if tripped && parentCtx.Err() == nil && strings.TrimSpace(os.Getenv("NEXTTRACE_POWPROVIDER")) == "" {
		fmt.Fprintf(logOut, ">>> 检测到 NextTrace 默认接口握手被拒 (websocket: bad handshake)，自动切换 sakura 备用通道重试一次...\n")
		out, tripped, runErr = attempt([]string{"NEXTTRACE_POWPROVIDER=sakura"})
	}
	return out, tripped, runErr
}

func executeGoECS(
	ctx context.Context,
	binPath string,
	workDir string,
	args []string,
	extraEnv []string,
	stream *liveStreamCollector,
) error {
	cmd := osexec.CommandContext(ctx, binPath, args...)
	cmd.Dir = workDir
	cmd.WaitDelay = 3 * time.Second
	env := append(os.Environ(), "NONINTERACTIVE=true", "noninteractive=true", "TERM=dumb")
	if len(extraEnv) > 0 {
		env = append(env, extraEnv...)
	}
	cmd.Env = env
	cmd.Stdout = stream
	cmd.Stderr = stream

	err := cmd.Run()
	stream.Close()
	return err
}

func hasSubstantiveNT3Output(raw string) bool {
	for _, ln := range strings.Split(raw, "\n") {
		if isLikelyRouteHopLine(strings.TrimSpace(ln)) {
			return true
		}
	}
	return false
}

func trimGoECSStageHeader(raw string) string {
	cleaned := strings.TrimSpace(raw)
	if cleaned == "" {
		return ""
	}
	lines := strings.Split(cleaned, "\n")
	for i, ln := range lines {
		if sectionBannerRe.MatchString(strings.TrimSpace(ln)) {
			return strings.TrimSpace(strings.Join(lines[i:], "\n"))
		}
	}
	return cleaned
}

type liveStreamOptions struct {
	maxWSHandshakeErrs int
	wsGraceTimeout     time.Duration
	onWSHandshakeTrip  func()
}

type liveStreamCollector struct {
	mu                 sync.Mutex
	logOut             io.Writer
	setProgress        func(int)
	rawBuf             bytes.Buffer
	lineBuf            bytes.Buffer
	curProgress        int
	wsHandshakeErrs    int
	maxWSHandshakeErrs int
	wsGraceTimeout     time.Duration
	wsGraceTimer       *time.Timer
	wsTripped          bool
	onWSHandshakeTrip  func()
}

func newLiveStreamCollector(logOut io.Writer, setProgress func(int), opts liveStreamOptions) *liveStreamCollector {
	return &liveStreamCollector{
		logOut:             logOut,
		setProgress:        setProgress,
		curProgress:        10,
		maxWSHandshakeErrs: opts.maxWSHandshakeErrs,
		wsGraceTimeout:     opts.wsGraceTimeout,
		onWSHandshakeTrip:  opts.onWSHandshakeTrip,
	}
}

func (c *liveStreamCollector) Write(p []byte) (int, error) {
	c.mu.Lock()
	defer c.mu.Unlock()

	for _, b := range p {
		if b == '\n' {
			c.emitLineLocked(c.lineBuf.String())
			c.lineBuf.Reset()
		} else {
			c.lineBuf.WriteByte(b)
		}
	}
	return len(p), nil
}

func (c *liveStreamCollector) Flush() {
	c.mu.Lock()
	defer c.mu.Unlock()
	if c.lineBuf.Len() > 0 {
		c.emitLineLocked(c.lineBuf.String())
		c.lineBuf.Reset()
	}
}

func (c *liveStreamCollector) Close() {
	c.mu.Lock()
	if c.lineBuf.Len() > 0 {
		c.emitLineLocked(c.lineBuf.String())
		c.lineBuf.Reset()
	}
	if c.wsGraceTimer != nil {
		c.wsGraceTimer.Stop()
		c.wsGraceTimer = nil
	}
	c.mu.Unlock()
}

func (c *liveStreamCollector) TrippedHandshake() bool {
	c.mu.Lock()
	defer c.mu.Unlock()
	return c.wsTripped
}

func (c *liveStreamCollector) WSHandshakeErrors() int {
	c.mu.Lock()
	defer c.mu.Unlock()
	return c.wsHandshakeErrs
}

func (c *liveStreamCollector) tripHandshakeLocked() {
	if c.wsTripped {
		return
	}
	c.wsTripped = true
	if c.wsGraceTimer != nil {
		c.wsGraceTimer.Stop()
		c.wsGraceTimer = nil
	}
	cb := c.onWSHandshakeTrip
	if cb != nil {
		go cb()
	}
}

func isLikelyRouteHopLine(trim string) bool {
	if trim == "" {
		return false
	}
	low := strings.ToLower(trim)
	if strings.Contains(low, " ms") {
		return true
	}
	if strings.Contains(trim, "AS") {
		for i := 0; i+2 < len(trim); i++ {
			if trim[i] == 'A' && trim[i+1] == 'S' && trim[i+2] >= '0' && trim[i+2] <= '9' {
				return true
			}
		}
	}
	return false
}

func (c *liveStreamCollector) emitLineLocked(rawLine string) {
	clean := ansiEscapeRe.ReplaceAllString(rawLine, "")
	if idx := strings.LastIndex(clean, "\r"); idx >= 0 {
		tail := strings.TrimSpace(clean[idx+1:])
		if tail != "" {
			clean = clean[idx+1:]
		} else {
			clean = strings.ReplaceAll(clean, "\r", "")
		}
	}
	trim := strings.TrimSpace(clean)
	if isSpinnerNoise(trim) {
		return
	}
	if isWSHandshakeNoise(trim) {
		c.wsHandshakeErrs++
		if c.wsHandshakeErrs == 1 && c.logOut != nil {
			fmt.Fprintln(c.logOut, strings.TrimRight(clean, " \t"))
		} else if c.wsHandshakeErrs == 2 && c.maxWSHandshakeErrs == 0 && c.logOut != nil {
			fmt.Fprintln(c.logOut, ">>> [已折叠] 检测到重复的 websocket: bad handshake 报错，后续相同刷屏已自动静默")
		}
		if c.maxWSHandshakeErrs > 0 && !c.wsTripped {
			if c.wsHandshakeErrs >= c.maxWSHandshakeErrs {
				c.tripHandshakeLocked()
			} else if c.wsGraceTimeout > 0 && c.wsGraceTimer == nil {
				c.wsGraceTimer = time.AfterFunc(c.wsGraceTimeout, func() {
					c.mu.Lock()
					defer c.mu.Unlock()
					if !c.wsTripped {
						c.tripHandshakeLocked()
					}
				})
			}
		}
		return
	}

	lineOut := strings.TrimRight(clean, " \t")
	if c.rawBuf.Len() < maxRawReportBytes {
		remain := maxRawReportBytes - c.rawBuf.Len()
		chunk := lineOut + "\n"
		if len(chunk) <= remain {
			c.rawBuf.WriteString(chunk)
		} else {
			c.rawBuf.WriteString(chunk[:remain])
		}
	}
	if c.logOut != nil {
		fmt.Fprintln(c.logOut, lineOut)
	}
	if c.wsHandshakeErrs > 0 && c.wsGraceTimer != nil && isLikelyRouteHopLine(trim) {
		c.wsGraceTimer.Stop()
		c.wsGraceTimer = nil
	}

	// Bump progress heuristically when major sections start
	low := strings.ToLower(trim)
	nextProg := c.curProgress
	switch {
	case strings.Contains(low, "基础信息") || strings.Contains(low, "system info"):
		nextProg = maxInt(nextProg, 16)
	case strings.Contains(low, "cpu"):
		nextProg = maxInt(nextProg, 28)
	case strings.Contains(low, "内存") || strings.Contains(low, "memory"):
		nextProg = maxInt(nextProg, 40)
	case strings.Contains(low, "硬盘") || strings.Contains(low, "disk"):
		nextProg = maxInt(nextProg, 54)
	case strings.Contains(low, "流媒体") || strings.Contains(low, "unlock"):
		nextProg = maxInt(nextProg, 68)
	case strings.Contains(low, "ip质量") || strings.Contains(low, "欺诈") || strings.Contains(low, "security"):
		nextProg = maxInt(nextProg, 78)
	case strings.Contains(low, "回程") || strings.Contains(low, "路由") || strings.Contains(low, "route"):
		nextProg = maxInt(nextProg, 85)
	case strings.Contains(low, "测速") || strings.Contains(low, "speed"):
		nextProg = maxInt(nextProg, 90)
	}
	if nextProg > c.curProgress && c.setProgress != nil {
		c.curProgress = nextProg
		c.setProgress(nextProg)
	}
}

func (c *liveStreamCollector) CapturedString() string {
	c.mu.Lock()
	defer c.mu.Unlock()
	return c.rawBuf.String()
}

// --- HTTP & Archive Helpers ---

func fetchURLString(ctx context.Context, url string, timeout time.Duration) (string, error) {
	b, err := fetchURLBytes(ctx, url, timeout, 512*1024)
	if err != nil {
		return "", err
	}
	return string(b), nil
}

func fetchURLBytes(ctx context.Context, url string, timeout time.Duration, maxBytes int64) ([]byte, error) {
	reqCtx, cancel := context.WithTimeout(ctx, timeout)
	defer cancel()

	req, err := http.NewRequestWithContext(reqCtx, http.MethodGet, url, nil)
	if err != nil {
		return nil, err
	}
	req.Header.Set("User-Agent", "ZeroPanel-Plugin-Installer/1.0")

	client := &http.Client{Timeout: timeout}
	resp, err := client.Do(req)
	if err != nil {
		return nil, err
	}
	defer resp.Body.Close()

	if resp.StatusCode < 200 || resp.StatusCode >= 300 {
		return nil, fmt.Errorf("HTTP %d", resp.StatusCode)
	}
	data, err := io.ReadAll(io.LimitReader(resp.Body, maxBytes+1))
	if err != nil {
		return nil, err
	}
	if int64(len(data)) > maxBytes {
		return nil, fmt.Errorf("响应体积超过安全上限 (%d bytes)", maxBytes)
	}
	return data, nil
}

func parseChecksumForAsset(checksumsText, assetName string) string {
	for _, ln := range strings.Split(checksumsText, "\n") {
		fields := strings.Fields(strings.TrimSpace(ln))
		if len(fields) >= 2 {
			fname := strings.TrimPrefix(fields[1], "*")
			if filepath.Base(fname) == assetName && len(fields[0]) == 64 {
				return strings.ToLower(fields[0])
			}
		}
	}
	return ""
}

func extractGoECSFromZip(zipData []byte, destPath string) error {
	zr, err := zip.NewReader(bytes.NewReader(zipData), int64(len(zipData)))
	if err != nil {
		return fmt.Errorf("解析 goecs 压缩包失败: %w", err)
	}
	for _, f := range zr.File {
		base := filepath.Base(f.Name)
		if f.FileInfo().IsDir() {
			continue
		}
		if base == "goecs" || strings.HasPrefix(base, "goecs_") && !strings.HasSuffix(base, ".txt") && !strings.HasSuffix(base, ".md") {
			rc, err := f.Open()
			if err != nil {
				return err
			}
			defer rc.Close()

			tmpPath := destPath + ".tmp"
			outFile, err := os.OpenFile(tmpPath, os.O_CREATE|os.O_WRONLY|os.O_TRUNC, 0o755)
			if err != nil {
				return err
			}
			written, copyErr := io.Copy(outFile, io.LimitReader(rc, maxExtractedBytes+1))
			closeErr := outFile.Close()
			if copyErr != nil {
				_ = os.Remove(tmpPath)
				return copyErr
			}
			if closeErr != nil {
				_ = os.Remove(tmpPath)
				return closeErr
			}
			if written > maxExtractedBytes || written < 1024 {
				_ = os.Remove(tmpPath)
				return fmt.Errorf("goecs 二进制大小异常 (%d bytes)", written)
			}
			if err := os.Chmod(tmpPath, 0o755); err != nil {
				_ = os.Remove(tmpPath)
				return err
			}
			return os.Rename(tmpPath, destPath)
		}
	}
	return fmt.Errorf("压缩包中未找到 goecs 可执行文件")
}

func defaultEnum(val string, allowed []string, fallback string) string {
	v := strings.TrimSpace(val)
	for _, a := range allowed {
		if strings.EqualFold(v, a) {
			return a
		}
	}
	return fallback
}

func defaultInt(v, fallback int) int {
	if v <= 0 {
		return fallback
	}
	return v
}

func actorFromRequest(r *http.Request) (string, string) {
	if claims, ok := ipc.ClaimsFromContext(r.Context()); ok {
		return claims.Username, claims.ClientIP
	}
	return "admin", ""
}

func writeJSON(w http.ResponseWriter, code int, payload any) {
	w.Header().Set("Content-Type", "application/json; charset=utf-8")
	w.WriteHeader(code)
	_ = json.NewEncoder(w).Encode(payload)
}

func writeErr(w http.ResponseWriter, status int, code, msg string, detail map[string]any) {
	w.Header().Set("Content-Type", "application/json; charset=utf-8")
	w.WriteHeader(status)
	_ = json.NewEncoder(w).Encode(map[string]any{
		"error": map[string]any{
			"code":    code,
			"message": msg,
			"detail":  detail,
		},
	})
}
