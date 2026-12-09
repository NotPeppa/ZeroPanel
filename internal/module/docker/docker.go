package docker

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"os"
	osexec "os/exec"
	"path/filepath"
	"strconv"
	"strings"
	"sync/atomic"
	"syscall"
	"time"

	"github.com/coder/websocket"
	"github.com/creack/pty"

	"github.com/NotPeppa/ZeroPanel/internal/auth"
	"github.com/NotPeppa/ZeroPanel/internal/config"
	"github.com/NotPeppa/ZeroPanel/internal/ipc"
	"github.com/NotPeppa/ZeroPanel/internal/store"
	"github.com/NotPeppa/ZeroPanel/internal/system"
	sysExec "github.com/NotPeppa/ZeroPanel/internal/system/exec"
	"github.com/NotPeppa/ZeroPanel/internal/system/repo"
	"github.com/NotPeppa/ZeroPanel/internal/task"
)

type Options struct {
	SocketPath        string
	DaemonConfPath    string
	ComposeDir        string
	ScanDirs          []string
	IdleTimeout       time.Duration
	ExecCommandFunc   func(containerID, shell string) *osexec.Cmd
	ComposeActionFunc func(ctx context.Context, proj *store.ComposeProject, action string, logOut io.Writer) error
}

type Module struct {
	plat   system.Platform
	cfg    *config.Config
	store  *store.Store
	auth   *auth.Service
	tasks  *task.Manager
	runner *sysExec.Runner
	client *Client
	opts   Options
}

func New(plat system.Platform, cfg *config.Config, st *store.Store, authSvc *auth.Service, tasks *task.Manager, runner *sysExec.Runner, opts ...Options) *Module {
	var o Options
	if len(opts) > 0 {
		o = opts[0]
	}
	if o.IdleTimeout <= 0 {
		o.IdleTimeout = 30 * time.Minute
	}
	return &Module{
		plat:   plat,
		cfg:    cfg,
		store:  st,
		auth:   authSvc,
		tasks:  tasks,
		runner: runner,
		client: NewClient(o.SocketPath),
		opts:   o,
	}
}

func (m *Module) ID() string   { return "docker" }
func (m *Module) Name() string { return "Docker 容器与编排" }

// Available dynamically probes whether Docker Engine is reachable on this host (§8.2 & §9).
func (m *Module) Available(p system.Platform) (bool, string) {
	ctx, cancel := context.WithTimeout(context.Background(), 800*time.Millisecond)
	defer cancel()
	if err := m.client.Ping(ctx); err == nil {
		return true, ""
	}
	if _, err := osexec.LookPath("docker"); err == nil {
		return false, "已安装 Docker，但守护进程尚未启动"
	}
	return false, "未检测到 Docker Engine（可在容器管理页按需一键安装）"
}

func (m *Module) Start(ctx context.Context) error { return nil }
func (m *Module) Stop(ctx context.Context) error  { return nil }

func (m *Module) Register(mux *http.ServeMux) {
	// Engine status, one-click install/uninstall, service lifecycle & daemon.json
	mux.HandleFunc("GET /api/v1/nodes/{node}/docker/status", m.handleStatus)
	mux.HandleFunc("POST /api/v1/nodes/{node}/docker/install", m.handleInstallDocker)
	mux.HandleFunc("DELETE /api/v1/nodes/{node}/docker", m.handleUninstallDocker)
	mux.HandleFunc("POST /api/v1/nodes/{node}/docker/service/{action}", m.handleServiceAction)
	mux.HandleFunc("GET /api/v1/nodes/{node}/docker/daemon", m.handleGetDaemonConfig)
	mux.HandleFunc("PUT /api/v1/nodes/{node}/docker/daemon", m.handleUpdateDaemonConfig)

	// Containers & interactive exec WebSocket
	mux.HandleFunc("GET /api/v1/nodes/{node}/docker/containers", m.handleListContainers)
	mux.HandleFunc("POST /api/v1/nodes/{node}/docker/containers", m.handleCreateContainer)
	mux.HandleFunc("POST /api/v1/nodes/{node}/docker/containers/{id}/action", m.handleContainerAction)
	mux.HandleFunc("DELETE /api/v1/nodes/{node}/docker/containers/{id}", m.handleRemoveContainer)
	mux.HandleFunc("GET /api/v1/nodes/{node}/docker/containers/{id}/logs", m.handleContainerLogs)
	mux.HandleFunc("GET /api/v1/nodes/{node}/docker/containers/{id}/stats", m.handleContainerStats)
	mux.HandleFunc("POST /api/v1/nodes/{node}/docker/containers/{id}/exec/prepare", m.handlePrepareExec)
	mux.HandleFunc("GET /api/v1/nodes/{node}/ws/docker/exec", m.handleWSContainerExec)

	// Compose stacks
	mux.HandleFunc("GET /api/v1/nodes/{node}/docker/compose", m.handleListCompose)
	mux.HandleFunc("GET /api/v1/nodes/{node}/docker/compose/discover", m.handleDiscoverCompose)
	mux.HandleFunc("POST /api/v1/nodes/{node}/docker/compose/import", m.handleImportCompose)
	mux.HandleFunc("POST /api/v1/nodes/{node}/docker/compose", m.handleCreateCompose)
	mux.HandleFunc("PUT /api/v1/nodes/{node}/docker/compose/{id}", m.handleUpdateCompose)
	mux.HandleFunc("POST /api/v1/nodes/{node}/docker/compose/{id}/action", m.handleComposeAction)
	mux.HandleFunc("DELETE /api/v1/nodes/{node}/docker/compose/{id}", m.handleDeleteCompose)

	// Images
	mux.HandleFunc("GET /api/v1/nodes/{node}/docker/images", m.handleListImages)
	mux.HandleFunc("POST /api/v1/nodes/{node}/docker/images/pull", m.handlePullImage)
	mux.HandleFunc("DELETE /api/v1/nodes/{node}/docker/images/{id}", m.handleRemoveImage)
	mux.HandleFunc("POST /api/v1/nodes/{node}/docker/images/prune", m.handlePruneImages)

	// Networks
	mux.HandleFunc("GET /api/v1/nodes/{node}/docker/networks", m.handleListNetworks)
	mux.HandleFunc("POST /api/v1/nodes/{node}/docker/networks", m.handleCreateNetwork)
	mux.HandleFunc("DELETE /api/v1/nodes/{node}/docker/networks/{id}", m.handleRemoveNetwork)

	// Volumes
	mux.HandleFunc("GET /api/v1/nodes/{node}/docker/volumes", m.handleListVolumes)
	mux.HandleFunc("POST /api/v1/nodes/{node}/docker/volumes", m.handleCreateVolume)
	mux.HandleFunc("DELETE /api/v1/nodes/{node}/docker/volumes/{name}", m.handleRemoveVolume)
	mux.HandleFunc("POST /api/v1/nodes/{node}/docker/volumes/prune", m.handlePruneVolumes)
}

type DaemonConfigView struct {
	RegistryMirrors []string `json:"registry_mirrors"`
	LiveRestore     bool     `json:"live_restore"`
	LogMaxSize      string   `json:"log_max_size"`
	LogMaxFile      string   `json:"log_max_file"`
	IPv6            bool     `json:"ipv6"`
	ConfigPath      string   `json:"config_path"`
}

func (m *Module) daemonConfigPath() string {
	if m.opts.DaemonConfPath != "" {
		return m.opts.DaemonConfPath
	}
	if os.Geteuid() == 0 {
		return "/etc/docker/daemon.json"
	}
	return filepath.Join(m.cfg.Paths.DataDir, "docker", "daemon.json")
}

func (m *Module) readDaemonConfig() DaemonConfigView {
	p := m.daemonConfigPath()
	view := DaemonConfigView{
		RegistryMirrors: []string{},
		LiveRestore:     true,
		LogMaxSize:      "50m",
		LogMaxFile:      "3",
		ConfigPath:      p,
	}
	raw, err := os.ReadFile(p)
	if err != nil {
		return view
	}
	var doc map[string]any
	if json.Unmarshal(raw, &doc) != nil {
		return view
	}
	if arr, ok := doc["registry-mirrors"].([]any); ok {
		mirrors := make([]string, 0, len(arr))
		for _, v := range arr {
			if s, ok := v.(string); ok && strings.TrimSpace(s) != "" {
				mirrors = append(mirrors, strings.TrimSpace(s))
			}
		}
		view.RegistryMirrors = mirrors
	}
	if lr, ok := doc["live-restore"].(bool); ok {
		view.LiveRestore = lr
	}
	if v6, ok := doc["ipv6"].(bool); ok {
		view.IPv6 = v6
	}
	if logOpts, ok := doc["log-opts"].(map[string]any); ok {
		if ms, ok := logOpts["max-size"].(string); ok && ms != "" {
			view.LogMaxSize = ms
		}
		if mf, ok := logOpts["max-file"].(string); ok && mf != "" {
			view.LogMaxFile = mf
		}
	}
	return view
}

func (m *Module) writeDaemonConfig(upd DaemonConfigView) error {
	p := m.daemonConfigPath()
	doc := make(map[string]any)
	if raw, err := os.ReadFile(p); err == nil {
		_ = json.Unmarshal(raw, &doc)
	}

	var cleanMirrors []string
	for _, u := range upd.RegistryMirrors {
		u = strings.TrimSpace(u)
		if u == "" {
			continue
		}
		parsed, err := url.Parse(u)
		if err != nil || (parsed.Scheme != "https" && parsed.Scheme != "http") || parsed.Host == "" {
			return fmt.Errorf("镜像加速源地址格式无效（需以 https:// 或 http:// 开头）: %q", u)
		}
		cleanMirrors = append(cleanMirrors, u)
	}
	if len(cleanMirrors) > 0 {
		doc["registry-mirrors"] = cleanMirrors
	} else {
		delete(doc, "registry-mirrors")
	}

	doc["live-restore"] = upd.LiveRestore
	if upd.IPv6 {
		doc["ipv6"] = true
	} else {
		delete(doc, "ipv6")
	}

	maxSize := strings.TrimSpace(upd.LogMaxSize)
	if maxSize == "" {
		maxSize = "50m"
	}
	maxFile := strings.TrimSpace(upd.LogMaxFile)
	if maxFile == "" {
		maxFile = "3"
	}
	doc["log-driver"] = "json-file"
	doc["log-opts"] = map[string]string{
		"max-size": maxSize,
		"max-file": maxFile,
	}

	encoded, err := json.MarshalIndent(doc, "", "  ")
	if err != nil {
		return err
	}
	if err := os.MkdirAll(filepath.Dir(p), 0o755); err != nil {
		return err
	}
	tmp := p + ".tmp"
	if err := os.WriteFile(tmp, append(encoded, '\n'), 0o644); err != nil {
		return err
	}
	return os.Rename(tmp, p)
}

func (m *Module) handleStatus(w http.ResponseWriter, r *http.Request) {
	ctx, cancel := context.WithTimeout(r.Context(), 4*time.Second)
	defer cancel()

	sock := m.client.SocketPath()
	_, sockErr := os.Stat(sock)
	_, binErr := osexec.LookPath("docker")
	installed := sockErr == nil || binErr == nil

	var eng *EngineInfo
	running := false
	if info, err := m.client.InspectEngine(ctx); err == nil {
		installed = true
		running = true
		eng = info
	}
	if os.Geteuid() != 0 && m.store != nil {
		if v, err := m.store.GetSetting(r.Context(), "dev_plugin_docker"); err == nil {
			if v == "1" {
				installed = true
				running = true
			} else if v == "0" {
				installed = false
				running = false
				eng = nil
			}
		}
	}

	_, _, composeVer, composeOK := detectComposeCLI()
	osInfo := m.plat.Info()
	policy, _ := m.store.GetSetting(r.Context(), "repo_policy")
	if policy == "" {
		policy = "all"
	}

	type installOption struct {
		Value       string `json:"value"`
		Label       string `json:"label"`
		Recommended bool   `json:"recommended"`
	}
	var installSources []installOption
	if osInfo.Family == "alpine" {
		installSources = []installOption{
			{Value: "distro", Label: "Alpine 官方仓库 (docker + docker-cli-compose · L1 原生源)", Recommended: true},
		}
	} else if policy == "distro_only" {
		installSources = []installOption{
			{Value: "distro", Label: "系统发行版官方源 (兼容 L1 distro_only 策略)", Recommended: true},
		}
	} else {
		installSources = []installOption{
			{Value: "docker-ce", Label: "Docker 官方源 (docker-ce + compose-plugin · L2 最新稳定版)", Recommended: true},
			{Value: "distro", Label: "系统发行版自带源 (免外部仓库 · L1 原生源)", Recommended: false},
		}
	}

	writeJSON(w, http.StatusOK, map[string]any{
		"installed":         installed,
		"running":           running,
		"socket_path":       sock,
		"compose_available": composeOK,
		"compose_version":   composeVer,
		"engine":            eng,
		"daemon_config":     m.readDaemonConfig(),
		"install_sources":   installSources,
		"repo_policy":       policy,
	})
}

func (m *Module) handleInstallDocker(w http.ResponseWriter, r *http.Request) {
	ctx := r.Context()
	var req struct {
		Source          string   `json:"source"` // "docker-ce" | "distro"
		RegistryMirrors []string `json:"registry_mirrors"`
		AcceptRepos     []string `json:"accept_repos"`
	}
	_ = json.NewDecoder(http.MaxBytesReader(w, r.Body, 16384)).Decode(&req)

	osInfo := m.plat.Info()
	source := strings.ToLower(strings.TrimSpace(req.Source))
	if source == "" {
		if osInfo.Family == "alpine" {
			source = "distro"
		} else {
			source = "docker-ce"
		}
	}
	if source != "docker-ce" && source != "distro" {
		writeErr(w, http.StatusBadRequest, "INVALID_SOURCE", "安装源必须为 docker-ce 或 distro", nil)
		return
	}

	actor, ip := m.actorIP(r)
	if source == "docker-ce" && osInfo.Family != "alpine" {
		if _, err := repo.VerifyRepoAllowed(ctx, m.store, actor, ip, "docker-ce", req.AcceptRepos); err != nil {
			writeErr(w, http.StatusForbidden, "REPO_POLICY_BLOCKED", err.Error(), nil)
			return
		}
	}

	tRec, err := m.tasks.Submit(ctx, "docker.install", "pkg", actor, func(bgCtx context.Context, logOut io.Writer, setProgress func(int)) error {
		setProgress(15)
		isRoot := os.Geteuid() == 0
		var pkgs []string

		switch osInfo.Family {
		case "alpine":
			pkgs = []string{"docker", "docker-cli-compose"}
		case "rhel":
			if source == "docker-ce" {
				pkgs = []string{"docker-ce", "docker-ce-cli", "containerd.io", "docker-compose-plugin"}
				if isRoot && m.runner != nil {
					repoURL := "https://download.docker.com/linux/centos/docker-ce.repo"
					fmt.Fprintf(logOut, "==> 配置 Docker 官方软件源: %s\n", repoURL)
					_, _ = m.runner.Run(bgCtx, 45*time.Second, "dnf", "config-manager", "--add-repo", repoURL)
				}
			} else {
				pkgs = []string{"docker"}
			}
		default: // debian / ubuntu
			if source == "docker-ce" {
				pkgs = []string{"docker-ce", "docker-ce-cli", "containerd.io", "docker-compose-plugin"}
			} else {
				pkgs = []string{"docker.io", "docker-compose-v2"}
			}
		}

		setProgress(35)
		if isRoot {
			fmt.Fprintf(logOut, "==> 正在安装软件包: %v\n", pkgs)
			if err := m.plat.Pkg().Install(bgCtx, pkgs, logOut); err != nil {
				_ = m.store.WriteAudit(bgCtx, actor, ip, "docker.install", source, "failed", err.Error())
				return fmt.Errorf("安装 Docker 软件包失败: %w", err)
			}
		} else {
			fmt.Fprintf(logOut, "[dev-mode] Simulated Docker install (source=%s, packages=%v)\n", source, pkgs)
			if m.store != nil {
				_ = m.store.SetSetting(bgCtx, "dev_plugin_docker", "1")
			}
		}

		setProgress(75)
		// Write initial daemon.json with live-restore + log rotation (+ optional mirrors)
		initCfg := m.readDaemonConfig()
		initCfg.LiveRestore = true
		if len(req.RegistryMirrors) > 0 {
			initCfg.RegistryMirrors = req.RegistryMirrors
		}
		if err := m.writeDaemonConfig(initCfg); err != nil {
			return err
		}
		fmt.Fprintf(logOut, "==> 已写入守护进程配置 (%s, live-restore=true, 日志轮转 50m*3)\n", initCfg.ConfigPath)

		if isRoot {
			_ = m.plat.Service().Enable("docker")
			if err := m.plat.Service().Start("docker"); err != nil {
				return fmt.Errorf("启动 docker 服务失败: %w", err)
			}
		}
		setProgress(100)
		_ = m.store.WriteAudit(bgCtx, actor, ip, "docker.install", source, "success", "")
		fmt.Fprintln(logOut, "==> Docker Engine 与 Compose 环境就绪！")
		return nil
	})
	if err != nil {
		writeErr(w, http.StatusInternalServerError, "TASK_SUBMIT_FAILED", err.Error(), nil)
		return
	}
	writeJSON(w, http.StatusAccepted, map[string]any{"task_id": tRec.ID})
}

func (m *Module) handleUninstallDocker(w http.ResponseWriter, r *http.Request) {
	actor, ip := m.actorIP(r)
	osInfo := m.plat.Info()
	tRec, err := m.tasks.Submit(r.Context(), "docker.uninstall", "pkg", actor, func(bgCtx context.Context, logOut io.Writer, setProgress func(int)) error {
		setProgress(20)
		if os.Geteuid() == 0 {
			fmt.Fprintln(logOut, "==> 正在停止并禁用 Docker 守护服务...")
			_ = m.plat.Service().Stop("docker")
			_ = m.plat.Service().Disable("docker")
			setProgress(50)
			var removeCandidates []string
			switch osInfo.Family {
			case "alpine":
				removeCandidates = []string{"docker", "docker-cli-compose"}
			default:
				for _, cand := range []string{"docker-ce", "docker-ce-cli", "docker-compose-plugin", "docker.io", "docker"} {
					if ok, _, _ := m.plat.Pkg().IsInstalled(cand); ok {
						removeCandidates = append(removeCandidates, cand)
					}
				}
			}
			if len(removeCandidates) > 0 {
				fmt.Fprintf(logOut, "==> 正在移除 Docker 软件包 (%v，默认保留 /var/lib/docker 数据)...\n", removeCandidates)
				if err := m.plat.Pkg().Remove(bgCtx, removeCandidates, logOut); err != nil {
					_ = m.store.WriteAudit(bgCtx, actor, ip, "docker.uninstall", "docker", "failed", err.Error())
					return err
				}
			}
		} else {
			fmt.Fprintln(logOut, "[dev-mode] 模拟卸载 Docker Engine...")
			if m.store != nil {
				_ = m.store.SetSetting(bgCtx, "dev_plugin_docker", "0")
			}
		}
		setProgress(100)
		_ = m.store.WriteAudit(bgCtx, actor, ip, "docker.uninstall", "docker", "success", "")
		fmt.Fprintln(logOut, "==> Docker Engine 已卸载。")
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
			err = m.plat.Service().Start("docker")
		case "stop":
			err = m.plat.Service().Stop("docker")
		case "restart":
			err = m.plat.Service().Restart("docker")
		case "reload":
			err = m.plat.Service().Reload("docker")
		}
		if err != nil {
			writeErr(w, http.StatusBadRequest, "SERVICE_ACTION_FAILED", err.Error(), nil)
			return
		}
	}
	actor, ip := m.actorIP(r)
	_ = m.store.WriteAudit(r.Context(), actor, ip, "docker.service."+action, "docker", "success", "")
	writeJSON(w, http.StatusOK, map[string]any{"ok": true})
}

func (m *Module) handleGetDaemonConfig(w http.ResponseWriter, r *http.Request) {
	writeJSON(w, http.StatusOK, m.readDaemonConfig())
}

func (m *Module) handleUpdateDaemonConfig(w http.ResponseWriter, r *http.Request) {
	if !m.checkReverified(w, r, "修改 Docker 守护进程配置需要先完成二次验证") {
		return
	}
	var req struct {
		RegistryMirrors []string `json:"registry_mirrors"`
		LiveRestore     bool     `json:"live_restore"`
		LogMaxSize      string   `json:"log_max_size"`
		LogMaxFile      string   `json:"log_max_file"`
		IPv6            bool     `json:"ipv6"`
		RestartDaemon   bool     `json:"restart_daemon"`
	}
	if err := json.NewDecoder(http.MaxBytesReader(w, r.Body, 32768)).Decode(&req); err != nil {
		writeErr(w, http.StatusBadRequest, "INVALID_JSON", "请求格式无效", nil)
		return
	}
	if err := m.writeDaemonConfig(DaemonConfigView{
		RegistryMirrors: req.RegistryMirrors,
		LiveRestore:     req.LiveRestore,
		LogMaxSize:      req.LogMaxSize,
		LogMaxFile:      req.LogMaxFile,
		IPv6:            req.IPv6,
	}); err != nil {
		writeErr(w, http.StatusBadRequest, "DAEMON_CONFIG_INVALID", err.Error(), nil)
		return
	}
	if req.RestartDaemon && os.Geteuid() == 0 {
		_ = m.plat.Service().Restart("docker")
	}
	actor, ip := m.actorIP(r)
	_ = m.store.WriteAudit(r.Context(), actor, ip, "docker.update_daemon", m.daemonConfigPath(), "success", "")
	writeJSON(w, http.StatusOK, map[string]any{"updated": true, "daemon_config": m.readDaemonConfig()})
}

// --- Containers Handlers ---

func (m *Module) handleListContainers(w http.ResponseWriter, r *http.Request) {
	items, err := m.client.ListContainers(r.Context(), true)
	if err != nil {
		m.writeDockerErr(w, err)
		return
	}
	if items == nil {
		items = []ContainerSummary{}
	}
	writeJSON(w, http.StatusOK, map[string]any{"items": items})
}

func (m *Module) handleCreateContainer(w http.ResponseWriter, r *http.Request) {
	var spec CreateContainerSpec
	if err := json.NewDecoder(http.MaxBytesReader(w, r.Body, 65536)).Decode(&spec); err != nil {
		writeErr(w, http.StatusBadRequest, "INVALID_JSON", "请求格式无效", nil)
		return
	}
	spec.Image = strings.TrimSpace(spec.Image)
	if spec.Image == "" {
		writeErr(w, http.StatusBadRequest, "MISSING_IMAGE", "请填写镜像名称（如 nginx:alpine）", nil)
		return
	}
	if _, _, err := ParsePortBindings(spec.Ports); err != nil {
		writeErr(w, http.StatusBadRequest, "INVALID_PORTS", err.Error(), nil)
		return
	}

	actor, ip := m.actorIP(r)
	target := spec.Name
	if target == "" {
		target = spec.Image
	}
	tRec, err := m.tasks.Submit(r.Context(), "docker.container.create", "docker", actor, func(bgCtx context.Context, logOut io.Writer, setProgress func(int)) error {
		setProgress(20)
		cid, err := m.client.CreateAndStartContainer(bgCtx, spec, logOut)
		if err != nil {
			_ = m.store.WriteAudit(bgCtx, actor, ip, "docker.container.create", target, "failed", err.Error())
			return err
		}
		setProgress(100)
		_ = m.store.WriteAudit(bgCtx, actor, ip, "docker.container.create", target, "success", "id="+cid[:min(12, len(cid))])
		return nil
	})
	if err != nil {
		writeErr(w, http.StatusInternalServerError, "TASK_SUBMIT_FAILED", err.Error(), nil)
		return
	}
	writeJSON(w, http.StatusAccepted, map[string]any{"task_id": tRec.ID})
}

func (m *Module) handleContainerAction(w http.ResponseWriter, r *http.Request) {
	id := r.PathValue("id")
	var req struct {
		Action string `json:"action"`
	}
	_ = json.NewDecoder(http.MaxBytesReader(w, r.Body, 4096)).Decode(&req)
	action := strings.ToLower(strings.TrimSpace(req.Action))
	if err := m.client.ContainerAction(r.Context(), id, action); err != nil {
		m.writeDockerErr(w, err)
		return
	}
	actor, ip := m.actorIP(r)
	_ = m.store.WriteAudit(r.Context(), actor, ip, "docker.container."+action, id[:min(12, len(id))], "success", "")
	writeJSON(w, http.StatusOK, map[string]any{"ok": true})
}

func (m *Module) handleRemoveContainer(w http.ResponseWriter, r *http.Request) {
	id := r.PathValue("id")
	force := r.URL.Query().Get("force") == "true"
	volumes := r.URL.Query().Get("volumes") == "true"
	if err := m.client.RemoveContainer(r.Context(), id, force, volumes); err != nil {
		m.writeDockerErr(w, err)
		return
	}
	actor, ip := m.actorIP(r)
	_ = m.store.WriteAudit(r.Context(), actor, ip, "docker.container.remove", id[:min(12, len(id))], "success", fmt.Sprintf("force=%v volumes=%v", force, volumes))
	writeJSON(w, http.StatusOK, map[string]any{"deleted": true})
}

func (m *Module) handleContainerLogs(w http.ResponseWriter, r *http.Request) {
	id := r.PathValue("id")
	tail, _ := strconv.Atoi(r.URL.Query().Get("tail"))
	timestamps := r.URL.Query().Get("timestamps") == "true"
	logs, err := m.client.ContainerLogs(r.Context(), id, tail, timestamps)
	if err != nil {
		m.writeDockerErr(w, err)
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"logs": logs})
}

func (m *Module) handleContainerStats(w http.ResponseWriter, r *http.Request) {
	id := r.PathValue("id")
	stats, err := m.client.GetContainerStats(r.Context(), id)
	if err != nil {
		m.writeDockerErr(w, err)
		return
	}
	writeJSON(w, http.StatusOK, stats)
}

// --- Interactive Container Exec Terminal (PTY over WebSocket, §5.2 Rule 5) ---

func validateExecShell(sh string) string {
	switch strings.TrimSpace(sh) {
	case "/bin/bash", "bash":
		return "/bin/bash"
	case "/bin/ash", "ash":
		return "/bin/ash"
	case "/bin/sh", "sh", "":
		return "/bin/sh"
	default:
		return ""
	}
}

func (m *Module) handlePrepareExec(w http.ResponseWriter, r *http.Request) {
	if !m.checkReverified(w, r, "进入容器交互式终端需要先完成二次验证") {
		return
	}
	id := r.PathValue("id")
	if err := ValidateContainerID(id); err != nil {
		writeErr(w, http.StatusBadRequest, "INVALID_CONTAINER_ID", err.Error(), nil)
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"ready": true, "container_id": id})
}

type wsClientFrame struct {
	Type string `json:"type"` // "input" | "resize" | "ping"
	Data string `json:"data,omitempty"`
	Cols uint16 `json:"cols,omitempty"`
	Rows uint16 `json:"rows,omitempty"`
}

func (m *Module) handleWSContainerExec(w http.ResponseWriter, r *http.Request) {
	claims, ok := ipc.ClaimsFromContext(r.Context())
	if !ok || claims.IsRestrictedAPIKey() || (!claims.Reverified && (m.auth == nil || !m.auth.IsSessionRecentlyReverified(r.Context(), claims.SessionID, time.Now()))) {
		http.Error(w, "REVERIFY_REQUIRED", http.StatusForbidden)
		return
	}

	q := r.URL.Query()
	containerID := strings.TrimSpace(q.Get("id"))
	if err := ValidateContainerID(containerID); err != nil {
		http.Error(w, "INVALID_CONTAINER_ID", http.StatusBadRequest)
		return
	}
	shell := validateExecShell(q.Get("shell"))
	if shell == "" {
		http.Error(w, "INVALID_SHELL", http.StatusBadRequest)
		return
	}
	cols := clampDim(q.Get("cols"), 100, 20, 500)
	rows := clampDim(q.Get("rows"), 28, 5, 250)

	conn, err := websocket.Accept(w, r, &websocket.AcceptOptions{
		InsecureSkipVerify: true, // Gateway already enforced Origin
	})
	if err != nil {
		return
	}
	defer conn.CloseNow()

	var cmd *osexec.Cmd
	if m.opts.ExecCommandFunc != nil {
		cmd = m.opts.ExecCommandFunc(containerID, shell)
	} else {
		cmd = osexec.Command("docker", "exec", "-it", containerID, shell)
		if m.opts.SocketPath != "" {
			cmd.Env = append(os.Environ(), "TERM=xterm-256color", "DOCKER_HOST=unix://"+m.opts.SocketPath)
		} else {
			cmd.Env = append(os.Environ(), "TERM=xterm-256color")
		}
	}

	ptmx, err := pty.StartWithSize(cmd, &pty.Winsize{Rows: rows, Cols: cols})
	if err != nil {
		_ = conn.Close(websocket.StatusInternalError, "failed to start docker exec pty")
		return
	}

	openedAt := time.Now()
	actor, clientIP := claims.Username, claims.ClientIP
	shortID := containerID[:min(12, len(containerID))]
	if m.store != nil {
		_ = m.store.WriteAudit(context.Background(), actor, clientIP, "docker.exec.open", shortID, "success", "shell="+shell)
	}

	defer func() {
		_ = ptmx.Close()
		if cmd.Process != nil {
			_ = cmd.Process.Signal(syscall.SIGHUP)
			done := make(chan struct{})
			go func() {
				_, _ = cmd.Process.Wait()
				close(done)
			}()
			select {
			case <-done:
			case <-time.After(1 * time.Second):
				_ = cmd.Process.Kill()
				<-done
			}
		}
		if m.store != nil {
			durSec := int(time.Since(openedAt).Seconds())
			_ = m.store.WriteAudit(context.Background(), actor, clientIP, "docker.exec.close", shortID, "success", fmt.Sprintf("duration_sec=%d", durSec))
		}
	}()

	ctx, cancel := context.WithCancel(r.Context())
	defer cancel()

	var lastActive atomic.Int64
	lastActive.Store(time.Now().UnixNano())

	go func() {
		interval := m.opts.IdleTimeout / 4
		if interval < 100*time.Millisecond {
			interval = 100 * time.Millisecond
		}
		if interval > 10*time.Second {
			interval = 10 * time.Second
		}
		ticker := time.NewTicker(interval)
		defer ticker.Stop()
		for {
			select {
			case <-ctx.Done():
				return
			case <-ticker.C:
				if time.Since(time.Unix(0, lastActive.Load())) >= m.opts.IdleTimeout {
					_ = conn.Close(websocket.StatusPolicyViolation, "idle timeout exceeded")
					cancel()
					return
				}
			}
		}
	}()

	go func() {
		buf := make([]byte, 8192)
		for {
			n, rErr := ptmx.Read(buf)
			if n > 0 {
				lastActive.Store(time.Now().UnixNano())
				wCtx, wCancel := context.WithTimeout(ctx, 5*time.Second)
				err := conn.Write(wCtx, websocket.MessageBinary, buf[:n])
				wCancel()
				if err != nil {
					cancel()
					return
				}
			}
			if rErr != nil {
				_ = conn.Close(websocket.StatusNormalClosure, "exec exited")
				cancel()
				return
			}
		}
	}()

	for {
		msgType, data, rErr := conn.Read(ctx)
		if rErr != nil {
			cancel()
			return
		}
		lastActive.Store(time.Now().UnixNano())
		if msgType == websocket.MessageBinary {
			_, _ = ptmx.Write(data)
			continue
		}
		var cm wsClientFrame
		if json.Unmarshal(data, &cm) != nil {
			continue
		}
		switch cm.Type {
		case "input":
			if cm.Data != "" {
				_, _ = ptmx.Write([]byte(cm.Data))
			}
		case "resize":
			if cm.Cols >= 10 && cm.Rows >= 3 {
				_ = pty.Setsize(ptmx, &pty.Winsize{Cols: cm.Cols, Rows: cm.Rows})
			}
		}
	}
}

// --- Compose Handlers ---

func (m *Module) handleListCompose(w http.ResponseWriter, r *http.Request) {
	projects, err := m.store.ListComposeProjects(r.Context())
	if err != nil {
		writeErr(w, http.StatusInternalServerError, "DB_ERROR", err.Error(), nil)
		return
	}

	// Correlate live container counts per compose project if Docker daemon is reachable
	runningByProj := make(map[string]int)
	totalByProj := make(map[string]int)
	if containers, err := m.client.ListContainers(r.Context(), true); err == nil {
		for _, c := range containers {
			if c.ComposeProject == "" {
				continue
			}
			totalByProj[c.ComposeProject]++
			if c.State == "running" {
				runningByProj[c.ComposeProject]++
			}
		}
	}

	redactSecrets := false
	if claims, ok := ipc.ClaimsFromContext(r.Context()); ok && claims.IsReadOnlyAPIKey() {
		redactSecrets = true
	}

	out := make([]ComposeProjectView, 0, len(projects))
	for _, p := range projects {
		fileExists := syncProjectFromDisk(&p)
		if redactSecrets {
			p.EnvContent = ""
		}
		out = append(out, ComposeProjectView{
			ComposeProject: p,
			IsExternal:     m.isExternalComposeProject(&p),
			FileExists:     fileExists,
			RunningCount:   runningByProj[p.Name],
			TotalCount:     totalByProj[p.Name],
			Services:       ExtractComposeServiceNames(p.ComposeYML),
		})
	}
	writeJSON(w, http.StatusOK, map[string]any{"items": out})
}

func (m *Module) handleDiscoverCompose(w http.ResponseWriter, r *http.Request) {
	scanDir := strings.TrimSpace(r.URL.Query().Get("dir"))
	if scanDir != "" && !filepath.IsAbs(scanDir) {
		writeErr(w, http.StatusBadRequest, "INVALID_SCAN_DIR", "扫描目录必须为绝对路径", nil)
		return
	}
	items := m.DiscoverExternalCompose(r.Context(), scanDir)
	writeJSON(w, http.StatusOK, map[string]any{"items": items})
}

func (m *Module) handleImportCompose(w http.ResponseWriter, r *http.Request) {
	var req struct {
		Path   string `json:"path"`
		Name   string `json:"name"`
		Remark string `json:"remark"`
	}
	if err := json.NewDecoder(http.MaxBytesReader(w, r.Body, 32*1024)).Decode(&req); err != nil {
		writeErr(w, http.StatusBadRequest, "INVALID_JSON", "请求格式无效", nil)
		return
	}

	dirPath, composeFile, err := resolveImportTarget(req.Path)
	if err != nil {
		writeErr(w, http.StatusBadRequest, "INVALID_COMPOSE_PATH", err.Error(), nil)
		return
	}

	ymlText, err := readFileLimited(composeFile, maxComposeFileBytes)
	if err != nil {
		writeErr(w, http.StatusBadRequest, "READ_COMPOSE_FAILED", fmt.Sprintf("读取编排文件失败: %v", err), nil)
		return
	}
	var envText string
	if rawEnv, envErr := readFileLimited(filepath.Join(dirPath, ".env"), maxEnvFileBytes); envErr == nil {
		envText = rawEnv
	}

	name := strings.ToLower(strings.TrimSpace(req.Name))
	if name == "" {
		name = sanitizeComposeProjectName(filepath.Base(dirPath))
	}
	services, err := ValidateComposeProject(name, ymlText)
	if err != nil {
		writeErr(w, http.StatusBadRequest, "INVALID_COMPOSE", err.Error(), nil)
		return
	}

	// Prevent duplicate adoption of the same directory
	if existingList, lErr := m.store.ListComposeProjects(r.Context()); lErr == nil {
		cleanDir := filepath.Clean(dirPath)
		for _, ep := range existingList {
			if filepath.Clean(ep.DirPath) == cleanDir {
				writeErr(w, http.StatusConflict, "COMPOSE_DIR_EXISTS", fmt.Sprintf("目录 %s 已纳管为项目 %q", cleanDir, ep.Name), nil)
				return
			}
		}
	}

	proj := &store.ComposeProject{
		Name:        name,
		DirPath:     dirPath,
		ComposeFile: composeFile,
		ComposeYML:  ymlText,
		EnvContent:  envText,
		Remark:      strings.TrimSpace(req.Remark),
		AutoStart:   false,
	}
	created, err := m.store.CreateComposeProject(r.Context(), proj)
	if err != nil {
		writeErr(w, http.StatusConflict, "COMPOSE_EXISTS", "同名 Compose 编排项目已存在，请指定其他项目名", nil)
		return
	}

	actor, ip := m.actorIP(r)
	_ = m.store.WriteAudit(r.Context(), actor, ip, "docker.compose.import", created.Name, "success", composeFile)

	var runningCount, totalCount int
	if containers, cErr := m.client.ListContainers(r.Context(), true); cErr == nil {
		for _, c := range containers {
			if c.ComposeProject == created.Name {
				totalCount++
				if c.State == "running" {
					runningCount++
				}
			}
		}
	}

	writeJSON(w, http.StatusCreated, map[string]any{
		"item": ComposeProjectView{
			ComposeProject: *created,
			IsExternal:     m.isExternalComposeProject(created),
			FileExists:     true,
			RunningCount:   runningCount,
			TotalCount:     totalCount,
			Services:       services,
		},
	})
}

func (m *Module) handleCreateCompose(w http.ResponseWriter, r *http.Request) {
	var req struct {
		Name       string `json:"name"`
		ComposeYML string `json:"compose_yml"`
		EnvContent string `json:"env_content"`
		Remark     string `json:"remark"`
		AutoStart  bool   `json:"auto_start"`
	}
	if err := json.NewDecoder(http.MaxBytesReader(w, r.Body, 512*1024)).Decode(&req); err != nil {
		writeErr(w, http.StatusBadRequest, "INVALID_JSON", "请求格式无效", nil)
		return
	}
	req.Name = strings.ToLower(strings.TrimSpace(req.Name))
	if _, err := ValidateComposeProject(req.Name, req.ComposeYML); err != nil {
		writeErr(w, http.StatusBadRequest, "INVALID_COMPOSE", err.Error(), nil)
		return
	}

	dirPath := filepath.Join(m.composeBaseDir(), req.Name)
	proj := &store.ComposeProject{
		Name:        req.Name,
		DirPath:     dirPath,
		ComposeFile: filepath.Join(dirPath, "compose.yaml"),
		ComposeYML:  req.ComposeYML,
		EnvContent:  req.EnvContent,
		Remark:      strings.TrimSpace(req.Remark),
		AutoStart:   req.AutoStart,
	}
	if err := m.writeComposeFiles(proj); err != nil {
		writeErr(w, http.StatusInternalServerError, "WRITE_COMPOSE_FAILED", err.Error(), nil)
		return
	}
	created, err := m.store.CreateComposeProject(r.Context(), proj)
	if err != nil {
		writeErr(w, http.StatusConflict, "COMPOSE_EXISTS", "同名 Compose 编排项目已存在", nil)
		return
	}

	actor, ip := m.actorIP(r)
	_ = m.store.WriteAudit(r.Context(), actor, ip, "docker.compose.create", created.Name, "success", created.DirPath)

	var taskID string
	if created.AutoStart && m.tasks != nil {
		if tRec, err := m.tasks.Submit(r.Context(), "docker.compose.up."+created.Name, "docker", actor, func(bgCtx context.Context, logOut io.Writer, setProgress func(int)) error {
			setProgress(25)
			if err := m.executeComposeAction(bgCtx, created, "up", logOut); err != nil {
				return err
			}
			setProgress(100)
			return nil
		}); err == nil {
			taskID = tRec.ID
		}
	}
	writeJSON(w, http.StatusCreated, map[string]any{"item": created, "task_id": taskID})
}

func (m *Module) handleUpdateCompose(w http.ResponseWriter, r *http.Request) {
	id, err := strconv.ParseInt(r.PathValue("id"), 10, 64)
	if err != nil || id <= 0 {
		writeErr(w, http.StatusBadRequest, "INVALID_ID", "无效的项目 ID", nil)
		return
	}
	existing, err := m.store.GetComposeProject(r.Context(), id)
	if err != nil {
		writeErr(w, http.StatusNotFound, "COMPOSE_NOT_FOUND", "编排项目不存在", nil)
		return
	}

	var req struct {
		ComposeYML string `json:"compose_yml"`
		EnvContent string `json:"env_content"`
		Remark     string `json:"remark"`
		AutoStart  bool   `json:"auto_start"`
		Redeploy   bool   `json:"redeploy"`
	}
	if err := json.NewDecoder(http.MaxBytesReader(w, r.Body, 512*1024)).Decode(&req); err != nil {
		writeErr(w, http.StatusBadRequest, "INVALID_JSON", "请求格式无效", nil)
		return
	}
	if _, err := ValidateComposeProject(existing.Name, req.ComposeYML); err != nil {
		writeErr(w, http.StatusBadRequest, "INVALID_COMPOSE", err.Error(), nil)
		return
	}

	existing.ComposeYML = req.ComposeYML
	existing.EnvContent = req.EnvContent
	existing.Remark = strings.TrimSpace(req.Remark)
	existing.AutoStart = req.AutoStart
	if err := m.writeComposeFiles(existing); err != nil {
		writeErr(w, http.StatusInternalServerError, "WRITE_COMPOSE_FAILED", err.Error(), nil)
		return
	}
	updated, err := m.store.UpdateComposeProject(r.Context(), existing)
	if err != nil {
		writeErr(w, http.StatusInternalServerError, "DB_ERROR", err.Error(), nil)
		return
	}

	actor, ip := m.actorIP(r)
	_ = m.store.WriteAudit(r.Context(), actor, ip, "docker.compose.update", updated.Name, "success", "")

	var taskID string
	if req.Redeploy && m.tasks != nil {
		if tRec, err := m.tasks.Submit(r.Context(), "docker.compose.up."+updated.Name, "docker", actor, func(bgCtx context.Context, logOut io.Writer, setProgress func(int)) error {
			setProgress(25)
			if err := m.executeComposeAction(bgCtx, updated, "up", logOut); err != nil {
				return err
			}
			setProgress(100)
			return nil
		}); err == nil {
			taskID = tRec.ID
		}
	}
	writeJSON(w, http.StatusOK, map[string]any{"item": updated, "task_id": taskID})
}

func (m *Module) handleComposeAction(w http.ResponseWriter, r *http.Request) {
	id, err := strconv.ParseInt(r.PathValue("id"), 10, 64)
	if err != nil || id <= 0 {
		writeErr(w, http.StatusBadRequest, "INVALID_ID", "无效的项目 ID", nil)
		return
	}
	proj, err := m.store.GetComposeProject(r.Context(), id)
	if err != nil {
		writeErr(w, http.StatusNotFound, "COMPOSE_NOT_FOUND", "编排项目不存在", nil)
		return
	}
	var req struct {
		Action string `json:"action"` // up | down | restart | pull | stop | start
	}
	_ = json.NewDecoder(http.MaxBytesReader(w, r.Body, 4096)).Decode(&req)
	action := strings.ToLower(strings.TrimSpace(req.Action))
	switch action {
	case "up", "down", "restart", "pull", "stop", "start":
	default:
		writeErr(w, http.StatusBadRequest, "INVALID_ACTION", "不支持的编排操作", nil)
		return
	}

	actor, ip := m.actorIP(r)
	tRec, err := m.tasks.Submit(r.Context(), "docker.compose."+action+"."+proj.Name, "docker", actor, func(bgCtx context.Context, logOut io.Writer, setProgress func(int)) error {
		setProgress(25)
		if err := m.executeComposeAction(bgCtx, proj, action, logOut); err != nil {
			_ = m.store.WriteAudit(bgCtx, actor, ip, "docker.compose."+action, proj.Name, "failed", err.Error())
			return err
		}
		setProgress(100)
		_ = m.store.WriteAudit(bgCtx, actor, ip, "docker.compose."+action, proj.Name, "success", "")
		return nil
	})
	if err != nil {
		writeErr(w, http.StatusInternalServerError, "TASK_SUBMIT_FAILED", err.Error(), nil)
		return
	}
	writeJSON(w, http.StatusAccepted, map[string]any{"task_id": tRec.ID})
}

func (m *Module) handleDeleteCompose(w http.ResponseWriter, r *http.Request) {
	id, err := strconv.ParseInt(r.PathValue("id"), 10, 64)
	if err != nil || id <= 0 {
		writeErr(w, http.StatusBadRequest, "INVALID_ID", "无效的项目 ID", nil)
		return
	}
	proj, err := m.store.GetComposeProject(r.Context(), id)
	if err != nil {
		writeErr(w, http.StatusNotFound, "COMPOSE_NOT_FOUND", "编排项目不存在", nil)
		return
	}
	runDown := r.URL.Query().Get("down") != "false"
	purgeFiles := r.URL.Query().Get("purge_files") == "true"
	if runDown {
		_ = m.executeComposeAction(r.Context(), proj, "down", io.Discard)
	}
	if purgeFiles && !m.isExternalComposeProject(proj) && proj.DirPath != "" {
		_ = os.RemoveAll(proj.DirPath)
	}
	if err := m.store.DeleteComposeProject(r.Context(), id); err != nil {
		writeErr(w, http.StatusInternalServerError, "DB_ERROR", err.Error(), nil)
		return
	}
	actor, ip := m.actorIP(r)
	_ = m.store.WriteAudit(r.Context(), actor, ip, "docker.compose.delete", proj.Name, "success", fmt.Sprintf("purge_files=%v", purgeFiles))
	writeJSON(w, http.StatusOK, map[string]any{"deleted": true})
}

// --- Images, Networks & Volumes Handlers ---

func (m *Module) handleListImages(w http.ResponseWriter, r *http.Request) {
	items, err := m.client.ListImages(r.Context())
	if err != nil {
		m.writeDockerErr(w, err)
		return
	}
	if items == nil {
		items = []ImageSummary{}
	}
	writeJSON(w, http.StatusOK, map[string]any{"items": items})
}

func (m *Module) handlePullImage(w http.ResponseWriter, r *http.Request) {
	var req struct {
		Image string `json:"image"`
	}
	_ = json.NewDecoder(http.MaxBytesReader(w, r.Body, 8192)).Decode(&req)
	ref := strings.TrimSpace(req.Image)
	if ref == "" {
		writeErr(w, http.StatusBadRequest, "MISSING_IMAGE", "请输入要拉取的镜像名称（如 redis:7-alpine）", nil)
		return
	}
	actor, ip := m.actorIP(r)
	tRec, err := m.tasks.Submit(r.Context(), "docker.image.pull", "docker", actor, func(bgCtx context.Context, logOut io.Writer, setProgress func(int)) error {
		setProgress(20)
		fmt.Fprintf(logOut, "==> 开始拉取镜像: %s\n", ref)
		if err := m.client.PullImage(bgCtx, ref, logOut); err != nil {
			_ = m.store.WriteAudit(bgCtx, actor, ip, "docker.image.pull", ref, "failed", err.Error())
			return err
		}
		setProgress(100)
		_ = m.store.WriteAudit(bgCtx, actor, ip, "docker.image.pull", ref, "success", "")
		fmt.Fprintf(logOut, "==> 镜像 %s 拉取完成！\n", ref)
		return nil
	})
	if err != nil {
		writeErr(w, http.StatusInternalServerError, "TASK_SUBMIT_FAILED", err.Error(), nil)
		return
	}
	writeJSON(w, http.StatusAccepted, map[string]any{"task_id": tRec.ID})
}

func (m *Module) handleRemoveImage(w http.ResponseWriter, r *http.Request) {
	id := r.PathValue("id")
	force := r.URL.Query().Get("force") == "true"
	if err := m.client.RemoveImage(r.Context(), id, force); err != nil {
		m.writeDockerErr(w, err)
		return
	}
	actor, ip := m.actorIP(r)
	_ = m.store.WriteAudit(r.Context(), actor, ip, "docker.image.remove", id, "success", "")
	writeJSON(w, http.StatusOK, map[string]any{"deleted": true})
}

func (m *Module) handlePruneImages(w http.ResponseWriter, r *http.Request) {
	reclaimed, count, err := m.client.PruneImages(r.Context())
	if err != nil {
		m.writeDockerErr(w, err)
		return
	}
	actor, ip := m.actorIP(r)
	_ = m.store.WriteAudit(r.Context(), actor, ip, "docker.image.prune", "dangling", "success", fmt.Sprintf("deleted=%d reclaimed=%d", count, reclaimed))
	writeJSON(w, http.StatusOK, map[string]any{"space_reclaimed": reclaimed, "deleted_count": count})
}

func (m *Module) handleListNetworks(w http.ResponseWriter, r *http.Request) {
	items, err := m.client.ListNetworks(r.Context())
	if err != nil {
		m.writeDockerErr(w, err)
		return
	}
	if items == nil {
		items = []NetworkSummary{}
	}
	writeJSON(w, http.StatusOK, map[string]any{"items": items})
}

func (m *Module) handleCreateNetwork(w http.ResponseWriter, r *http.Request) {
	var req struct {
		Name    string `json:"name"`
		Driver  string `json:"driver"`
		Subnet  string `json:"subnet"`
		Gateway string `json:"gateway"`
	}
	if err := json.NewDecoder(http.MaxBytesReader(w, r.Body, 8192)).Decode(&req); err != nil {
		writeErr(w, http.StatusBadRequest, "INVALID_JSON", "请求格式无效", nil)
		return
	}
	id, err := m.client.CreateNetwork(r.Context(), req.Name, req.Driver, req.Subnet, req.Gateway)
	if err != nil {
		m.writeDockerErr(w, err)
		return
	}
	actor, ip := m.actorIP(r)
	_ = m.store.WriteAudit(r.Context(), actor, ip, "docker.network.create", req.Name, "success", id)
	writeJSON(w, http.StatusCreated, map[string]any{"id": id})
}

func (m *Module) handleRemoveNetwork(w http.ResponseWriter, r *http.Request) {
	id := r.PathValue("id")
	if err := m.client.RemoveNetwork(r.Context(), id); err != nil {
		m.writeDockerErr(w, err)
		return
	}
	actor, ip := m.actorIP(r)
	_ = m.store.WriteAudit(r.Context(), actor, ip, "docker.network.remove", id, "success", "")
	writeJSON(w, http.StatusOK, map[string]any{"deleted": true})
}

func (m *Module) handleListVolumes(w http.ResponseWriter, r *http.Request) {
	items, err := m.client.ListVolumes(r.Context())
	if err != nil {
		m.writeDockerErr(w, err)
		return
	}
	if items == nil {
		items = []VolumeSummary{}
	}
	writeJSON(w, http.StatusOK, map[string]any{"items": items})
}

func (m *Module) handleCreateVolume(w http.ResponseWriter, r *http.Request) {
	var req struct {
		Name   string `json:"name"`
		Driver string `json:"driver"`
	}
	if err := json.NewDecoder(http.MaxBytesReader(w, r.Body, 8192)).Decode(&req); err != nil {
		writeErr(w, http.StatusBadRequest, "INVALID_JSON", "请求格式无效", nil)
		return
	}
	if err := m.client.CreateVolume(r.Context(), req.Name, req.Driver); err != nil {
		m.writeDockerErr(w, err)
		return
	}
	actor, ip := m.actorIP(r)
	_ = m.store.WriteAudit(r.Context(), actor, ip, "docker.volume.create", req.Name, "success", "")
	writeJSON(w, http.StatusCreated, map[string]any{"name": req.Name})
}

func (m *Module) handleRemoveVolume(w http.ResponseWriter, r *http.Request) {
	name := r.PathValue("name")
	force := r.URL.Query().Get("force") == "true"
	if err := m.client.RemoveVolume(r.Context(), name, force); err != nil {
		m.writeDockerErr(w, err)
		return
	}
	actor, ip := m.actorIP(r)
	_ = m.store.WriteAudit(r.Context(), actor, ip, "docker.volume.remove", name, "success", "")
	writeJSON(w, http.StatusOK, map[string]any{"deleted": true})
}

func (m *Module) handlePruneVolumes(w http.ResponseWriter, r *http.Request) {
	reclaimed, count, err := m.client.PruneVolumes(r.Context())
	if err != nil {
		m.writeDockerErr(w, err)
		return
	}
	actor, ip := m.actorIP(r)
	_ = m.store.WriteAudit(r.Context(), actor, ip, "docker.volume.prune", "unused", "success", fmt.Sprintf("deleted=%d reclaimed=%d", count, reclaimed))
	writeJSON(w, http.StatusOK, map[string]any{"space_reclaimed": reclaimed, "deleted_count": count})
}

// --- Helpers ---

func (m *Module) checkReverified(w http.ResponseWriter, r *http.Request, msg string) bool {
	claims, ok := ipc.ClaimsFromContext(r.Context())
	if !ok || claims.IsRestrictedAPIKey() || (!claims.Reverified && (m.auth == nil || !m.auth.IsSessionRecentlyReverified(r.Context(), claims.SessionID, time.Now()))) {
		writeErr(w, http.StatusForbidden, "REVERIFY_REQUIRED", msg, nil)
		return false
	}
	return true
}

func (m *Module) actorIP(r *http.Request) (string, string) {
	if claims, ok := ipc.ClaimsFromContext(r.Context()); ok {
		return claims.Username, claims.ClientIP
	}
	return "admin", "127.0.0.1"
}

func (m *Module) writeDockerErr(w http.ResponseWriter, err error) {
	if errors.Is(err, ErrDockerUnavailable) {
		writeErr(w, http.StatusServiceUnavailable, "DOCKER_UNAVAILABLE", err.Error(), nil)
		return
	}
	writeErr(w, http.StatusBadRequest, "DOCKER_ERROR", err.Error(), nil)
}

func clampDim(raw string, def, low, high uint16) uint16 {
	v, err := strconv.Atoi(raw)
	if err != nil || v < int(low) {
		return def
	}
	if v > int(high) {
		return high
	}
	return uint16(v)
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
