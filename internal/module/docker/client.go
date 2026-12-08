package docker

import (
	"bufio"
	"bytes"
	"context"
	"encoding/binary"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/url"
	"os"
	"regexp"
	"sort"
	"strconv"
	"strings"
	"time"
)

var (
	ErrDockerUnavailable = errors.New("未连接到 Docker 守护进程（请确认 Docker 已安装并处于运行状态）")
	containerIDRe        = regexp.MustCompile(`^[a-zA-Z0-9][a-zA-Z0-9_.-]{0,127}$`)
	containerNameRe      = regexp.MustCompile(`^[a-zA-Z0-9][a-zA-Z0-9_.-]{0,63}$`)
)

// Client is a zero-dependency Docker Engine HTTP API client over Unix domain socket.
type Client struct {
	socketOverride string
}

func NewClient(socketOverride string) *Client {
	return &Client{socketOverride: strings.TrimSpace(socketOverride)}
}

func (c *Client) SocketPath() string {
	if c.socketOverride != "" {
		return c.socketOverride
	}
	for _, candidate := range []string{"/var/run/docker.sock", "/run/docker.sock"} {
		if _, err := os.Stat(candidate); err == nil {
			return candidate
		}
	}
	return "/var/run/docker.sock"
}

func (c *Client) httpClient(timeout time.Duration) *http.Client {
	sock := c.SocketPath()
	if timeout <= 0 {
		timeout = 15 * time.Second
	}
	return &http.Client{
		Timeout: timeout,
		Transport: &http.Transport{
			DisableKeepAlives: false,
			DialContext: func(ctx context.Context, _, _ string) (net.Conn, error) {
				var d net.Dialer
				return d.DialContext(ctx, "unix", sock)
			},
		},
	}
}

func (c *Client) do(ctx context.Context, method, apiPath string, body any, timeout time.Duration) (*http.Response, error) {
	var rdr io.Reader
	if body != nil {
		raw, err := json.Marshal(body)
		if err != nil {
			return nil, err
		}
		rdr = bytes.NewReader(raw)
	}
	req, err := http.NewRequestWithContext(ctx, method, "http://docker"+apiPath, rdr)
	if err != nil {
		return nil, err
	}
	if body != nil {
		req.Header.Set("Content-Type", "application/json")
	}
	resp, err := c.httpClient(timeout).Do(req)
	if err != nil {
		var netErr net.Error
		if errors.As(err, &netErr) || os.IsNotExist(err) || strings.Contains(err.Error(), "connect:") || strings.Contains(err.Error(), "no such file") {
			return nil, ErrDockerUnavailable
		}
		return nil, err
	}
	return resp, nil
}

func decodeDockerError(resp *http.Response) error {
	raw, _ := io.ReadAll(io.LimitReader(resp.Body, 16384))
	var msgObj struct {
		Message string `json:"message"`
	}
	if json.Unmarshal(raw, &msgObj) == nil && strings.TrimSpace(msgObj.Message) != "" {
		return fmt.Errorf("Docker API 错误 (HTTP %d): %s", resp.StatusCode, strings.TrimSpace(msgObj.Message))
	}
	txt := strings.TrimSpace(string(raw))
	if txt == "" {
		txt = resp.Status
	}
	return fmt.Errorf("Docker API 错误 (HTTP %d): %s", resp.StatusCode, txt)
}

func (c *Client) Ping(ctx context.Context) error {
	resp, err := c.do(ctx, http.MethodGet, "/_ping", nil, 3*time.Second)
	if err != nil {
		return err
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		return decodeDockerError(resp)
	}
	return nil
}

type EngineInfo struct {
	ServerVersion     string `json:"server_version"`
	APIVersion        string `json:"api_version"`
	OS                string `json:"os"`
	Arch              string `json:"arch"`
	StorageDriver     string `json:"storage_driver"`
	CgroupDriver      string `json:"cgroup_driver"`
	DockerRootDir     string `json:"docker_root_dir"`
	ContainersTotal   int    `json:"containers_total"`
	ContainersRunning int    `json:"containers_running"`
	ContainersPaused  int    `json:"containers_paused"`
	ContainersStopped int    `json:"containers_stopped"`
	ImagesTotal       int    `json:"images_total"`
}

func (c *Client) InspectEngine(ctx context.Context) (*EngineInfo, error) {
	vResp, err := c.do(ctx, http.MethodGet, "/version", nil, 5*time.Second)
	if err != nil {
		return nil, err
	}
	defer vResp.Body.Close()
	if vResp.StatusCode != http.StatusOK {
		return nil, decodeDockerError(vResp)
	}
	var ver struct {
		Version    string `json:"Version"`
		ApiVersion string `json:"ApiVersion"`
		Os         string `json:"Os"`
		Arch       string `json:"Arch"`
	}
	if err := json.NewDecoder(vResp.Body).Decode(&ver); err != nil {
		return nil, err
	}

	out := &EngineInfo{
		ServerVersion: ver.Version,
		APIVersion:    ver.ApiVersion,
		OS:            ver.Os,
		Arch:          ver.Arch,
	}

	iResp, err := c.do(ctx, http.MethodGet, "/info", nil, 5*time.Second)
	if err == nil {
		defer iResp.Body.Close()
		if iResp.StatusCode == http.StatusOK {
			var info struct {
				Containers        int    `json:"Containers"`
				ContainersRunning int    `json:"ContainersRunning"`
				ContainersPaused  int    `json:"ContainersPaused"`
				ContainersStopped int    `json:"ContainersStopped"`
				Images            int    `json:"Images"`
				Driver            string `json:"Driver"`
				CgroupDriver      string `json:"CgroupDriver"`
				DockerRootDir     string `json:"DockerRootDir"`
			}
			if json.NewDecoder(iResp.Body).Decode(&info) == nil {
				out.ContainersTotal = info.Containers
				out.ContainersRunning = info.ContainersRunning
				out.ContainersPaused = info.ContainersPaused
				out.ContainersStopped = info.ContainersStopped
				out.ImagesTotal = info.Images
				out.StorageDriver = info.Driver
				out.CgroupDriver = info.CgroupDriver
				out.DockerRootDir = info.DockerRootDir
			}
		}
	}
	return out, nil
}

// --- Containers ---

type ContainerSummary struct {
	ID             string   `json:"id"`
	ShortID        string   `json:"short_id"`
	Name           string   `json:"name"`
	Image          string   `json:"image"`
	Command        string   `json:"command"`
	State          string   `json:"state"`
	Status         string   `json:"status"`
	Created        int64    `json:"created"`
	Ports          []string `json:"ports"`
	Mounts         []string `json:"mounts"`
	NetworkMode    string   `json:"network_mode"`
	ComposeProject     string   `json:"compose_project,omitempty"`
	ComposeService     string   `json:"compose_service,omitempty"`
	ComposeWorkingDir  string   `json:"compose_working_dir,omitempty"`
	ComposeConfigFiles string   `json:"compose_config_files,omitempty"`
}

type ContainerStats struct {
	CPUPercent float64 `json:"cpu_percent"`
	MemUsed    uint64  `json:"mem_used"`
	MemLimit   uint64  `json:"mem_limit"`
	MemPercent float64 `json:"mem_percent"`
	NetRxBytes uint64  `json:"net_rx_bytes"`
	NetTxBytes uint64  `json:"net_tx_bytes"`
}

type CreateContainerSpec struct {
	Name          string   `json:"name"`
	Image         string   `json:"image"`
	Ports         []string `json:"ports"`          // e.g. ["8080:80", "127.0.0.1:6379:6379/tcp"]
	Volumes       []string `json:"volumes"`        // e.g. ["/data/web:/usr/share/nginx/html:ro"]
	Env           []string `json:"env"`            // e.g. ["TZ=Asia/Shanghai"]
	Cmd           []string `json:"cmd"`            // optional command override
	NetworkMode   string   `json:"network_mode"`   // bridge | host | none | <custom>
	RestartPolicy string   `json:"restart_policy"` // no | always | unless-stopped | on-failure
	MemoryMB      int64    `json:"memory_mb"`      // optional memory limit in MiB
}

func ValidateContainerID(id string) error {
	id = strings.TrimSpace(id)
	if !containerIDRe.MatchString(id) {
		return fmt.Errorf("非法的容器标识 %q", id)
	}
	return nil
}

func (c *Client) ListContainers(ctx context.Context, all bool) ([]ContainerSummary, error) {
	q := "0"
	if all {
		q = "1"
	}
	resp, err := c.do(ctx, http.MethodGet, "/containers/json?all="+q, nil, 10*time.Second)
	if err != nil {
		return nil, err
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		return nil, decodeDockerError(resp)
	}

	var rawList []struct {
		ID      string            `json:"Id"`
		Names   []string          `json:"Names"`
		Image   string            `json:"Image"`
		Command string            `json:"Command"`
		Created int64             `json:"Created"`
		State   string            `json:"State"`
		Status  string            `json:"Status"`
		Labels  map[string]string `json:"Labels"`
		Ports   []struct {
			IP          string `json:"IP"`
			PrivatePort uint16 `json:"PrivatePort"`
			PublicPort  uint16 `json:"PublicPort"`
			Type        string `json:"Type"`
		} `json:"Ports"`
		HostConfig struct {
			NetworkMode string `json:"NetworkMode"`
		} `json:"HostConfig"`
		Mounts []struct {
			Source      string `json:"Source"`
			Destination string `json:"Destination"`
			RW          bool   `json:"RW"`
		} `json:"Mounts"`
	}
	if err := json.NewDecoder(resp.Body).Decode(&rawList); err != nil {
		return nil, err
	}

	out := make([]ContainerSummary, 0, len(rawList))
	for _, rc := range rawList {
		shortID := rc.ID
		if len(shortID) > 12 {
			shortID = shortID[:12]
		}
		name := shortID
		if len(rc.Names) > 0 && rc.Names[0] != "" {
			name = strings.TrimPrefix(rc.Names[0], "/")
		}

		portSet := make(map[string]struct{})
		var ports []string
		for _, p := range rc.Ports {
			proto := p.Type
			if proto == "" {
				proto = "tcp"
			}
			var formatted string
			if p.PublicPort > 0 {
				ip := p.IP
				if ip == "" {
					ip = "0.0.0.0"
				}
				// Collapse duplicate IPv6 `::` entry when `0.0.0.0` is already present
				if ip == "::" {
					alt := fmt.Sprintf("0.0.0.0:%d->%d/%s", p.PublicPort, p.PrivatePort, proto)
					if _, dup := portSet[alt]; dup {
						continue
					}
				}
				formatted = fmt.Sprintf("%s:%d->%d/%s", ip, p.PublicPort, p.PrivatePort, proto)
			} else {
				formatted = fmt.Sprintf("%d/%s", p.PrivatePort, proto)
			}
			if _, exists := portSet[formatted]; !exists {
				portSet[formatted] = struct{}{}
				ports = append(ports, formatted)
			}
		}

		var mounts []string
		for _, m := range rc.Mounts {
			mode := "rw"
			if !m.RW {
				mode = "ro"
			}
			mounts = append(mounts, fmt.Sprintf("%s:%s (%s)", m.Source, m.Destination, mode))
		}

		out = append(out, ContainerSummary{
			ID:             rc.ID,
			ShortID:        shortID,
			Name:           name,
			Image:          rc.Image,
			Command:        rc.Command,
			State:          strings.ToLower(rc.State),
			Status:         rc.Status,
			Created:        rc.Created,
			Ports:          ports,
			Mounts:         mounts,
			NetworkMode:    rc.HostConfig.NetworkMode,
			ComposeProject:     rc.Labels["com.docker.compose.project"],
			ComposeService:     rc.Labels["com.docker.compose.service"],
			ComposeWorkingDir:  rc.Labels["com.docker.compose.project.working_dir"],
			ComposeConfigFiles: rc.Labels["com.docker.compose.project.config_files"],
		})
	}
	SortContainersByCompose(out)
	return out, nil
}

// SortContainersByCompose groups containers belonging to the same Compose file/project adjacently,
// ordered by project -> config file/working dir -> service -> container name, followed by standalone containers.
func SortContainersByCompose(items []ContainerSummary) {
	sort.SliceStable(items, func(i, j int) bool {
		a, b := items[i], items[j]
		aHas := strings.TrimSpace(a.ComposeProject) != "" || strings.TrimSpace(a.ComposeConfigFiles) != ""
		bHas := strings.TrimSpace(b.ComposeProject) != "" || strings.TrimSpace(b.ComposeConfigFiles) != ""
		if aHas != bHas {
			return aHas
		}
		if aHas {
			ap := strings.ToLower(strings.TrimSpace(a.ComposeProject))
			bp := strings.ToLower(strings.TrimSpace(b.ComposeProject))
			if ap != bp {
				return ap < bp
			}
			af := strings.ToLower(strings.TrimSpace(firstNonEmptyStr(a.ComposeConfigFiles, a.ComposeWorkingDir)))
			bf := strings.ToLower(strings.TrimSpace(firstNonEmptyStr(b.ComposeConfigFiles, b.ComposeWorkingDir)))
			if af != bf {
				return af < bf
			}
			as := strings.ToLower(strings.TrimSpace(a.ComposeService))
			bs := strings.ToLower(strings.TrimSpace(b.ComposeService))
			if as != bs {
				return as < bs
			}
		} else {
			aRun := a.State == "running"
			bRun := b.State == "running"
			if aRun != bRun {
				return aRun
			}
		}
		an := strings.ToLower(strings.TrimSpace(a.Name))
		bn := strings.ToLower(strings.TrimSpace(b.Name))
		if an != bn {
			return an < bn
		}
		return a.Created > b.Created
	})
}

func firstNonEmptyStr(vals ...string) string {
	for _, v := range vals {
		if strings.TrimSpace(v) != "" {
			return v
		}
	}
	return ""
}

func (c *Client) GetContainerStats(ctx context.Context, id string) (*ContainerStats, error) {
	if err := ValidateContainerID(id); err != nil {
		return nil, err
	}
	resp, err := c.do(ctx, http.MethodGet, "/containers/"+url.PathEscape(id)+"/stats?stream=false", nil, 8*time.Second)
	if err != nil {
		return nil, err
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		return nil, decodeDockerError(resp)
	}

	var raw struct {
		CPUStats struct {
			CPUUsage struct {
				TotalUsage  uint64   `json:"total_usage"`
				PerCPUUsage []uint64 `json:"percpu_usage"`
			} `json:"cpu_usage"`
			SystemCPUUsage uint64 `json:"system_cpu_usage"`
			OnlineCPUs     uint32 `json:"online_cpus"`
		} `json:"cpu_stats"`
		PreCPUStats struct {
			CPUUsage struct {
				TotalUsage uint64 `json:"total_usage"`
			} `json:"cpu_usage"`
			SystemCPUUsage uint64 `json:"system_cpu_usage"`
		} `json:"precpu_stats"`
		MemoryStats struct {
			Usage uint64            `json:"usage"`
			Limit uint64            `json:"limit"`
			Stats map[string]uint64 `json:"stats"`
		} `json:"memory_stats"`
		Networks map[string]struct {
			RxBytes uint64 `json:"rx_bytes"`
			TxBytes uint64 `json:"tx_bytes"`
		} `json:"networks"`
	}
	if err := json.NewDecoder(resp.Body).Decode(&raw); err != nil {
		return nil, err
	}

	var cpuPct float64
	cpuDelta := float64(raw.CPUStats.CPUUsage.TotalUsage) - float64(raw.PreCPUStats.CPUUsage.TotalUsage)
	sysDelta := float64(raw.CPUStats.SystemCPUUsage) - float64(raw.PreCPUStats.SystemCPUUsage)
	if cpuDelta > 0 && sysDelta > 0 {
		cpus := float64(raw.CPUStats.OnlineCPUs)
		if cpus <= 0 {
			cpus = float64(len(raw.CPUStats.CPUUsage.PerCPUUsage))
		}
		if cpus <= 0 {
			cpus = 1
		}
		cpuPct = (cpuDelta / sysDelta) * cpus * 100.0
	}

	memUsed := raw.MemoryStats.Usage
	if inactive, ok := raw.MemoryStats.Stats["inactive_file"]; ok && memUsed > inactive {
		memUsed -= inactive
	} else if cache, ok := raw.MemoryStats.Stats["cache"]; ok && memUsed > cache {
		memUsed -= cache
	}
	var memPct float64
	if raw.MemoryStats.Limit > 0 {
		memPct = (float64(memUsed) / float64(raw.MemoryStats.Limit)) * 100.0
	}

	var rx, tx uint64
	for _, nw := range raw.Networks {
		rx += nw.RxBytes
		tx += nw.TxBytes
	}

	return &ContainerStats{
		CPUPercent: cpuPct,
		MemUsed:    memUsed,
		MemLimit:   raw.MemoryStats.Limit,
		MemPercent: memPct,
		NetRxBytes: rx,
		NetTxBytes: tx,
	}, nil
}

func ParsePortBindings(specs []string) (map[string]struct{}, map[string][]map[string]string, error) {
	exposed := make(map[string]struct{})
	bindings := make(map[string][]map[string]string)

	for _, raw := range specs {
		s := strings.TrimSpace(raw)
		if s == "" {
			continue
		}
		proto := "tcp"
		if idx := strings.LastIndex(s, "/"); idx > 0 {
			proto = strings.ToLower(strings.TrimSpace(s[idx+1:]))
			s = s[:idx]
			if proto != "tcp" && proto != "udp" {
				return nil, nil, fmt.Errorf("端口协议必须为 tcp 或 udp: %q", raw)
			}
		}
		parts := strings.Split(s, ":")
		var hostIP, hostPort, containerPort string
		switch len(parts) {
		case 2:
			hostIP = "0.0.0.0"
			hostPort = strings.TrimSpace(parts[0])
			containerPort = strings.TrimSpace(parts[1])
		case 3:
			hostIP = strings.TrimSpace(parts[0])
			hostPort = strings.TrimSpace(parts[1])
			containerPort = strings.TrimSpace(parts[2])
		default:
			return nil, nil, fmt.Errorf("端口映射格式应为 宿主机端口:容器端口 或 IP:宿主机端口:容器端口，当前值: %q", raw)
		}

		hpNum, err1 := strconv.Atoi(hostPort)
		cpNum, err2 := strconv.Atoi(containerPort)
		if err1 != nil || err2 != nil || hpNum < 1 || hpNum > 65535 || cpNum < 1 || cpNum > 65535 {
			return nil, nil, fmt.Errorf("端口号必须在 1–65535 之间: %q", raw)
		}
		key := fmt.Sprintf("%d/%s", cpNum, proto)
		exposed[key] = struct{}{}
		bindings[key] = append(bindings[key], map[string]string{
			"HostIp":   hostIP,
			"HostPort": strconv.Itoa(hpNum),
		})
	}
	return exposed, bindings, nil
}

func (c *Client) CreateAndStartContainer(ctx context.Context, spec CreateContainerSpec, logOut io.Writer) (string, error) {
	if logOut == nil {
		logOut = io.Discard
	}
	spec.Name = strings.TrimSpace(spec.Name)
	if spec.Name != "" && !containerNameRe.MatchString(spec.Name) {
		return "", fmt.Errorf("非法的容器名称 %q（仅允许字母、数字、下划线、点与连字符）", spec.Name)
	}
	spec.Image = strings.TrimSpace(spec.Image)
	if spec.Image == "" || strings.ContainsAny(spec.Image, " \t\r\n") {
		return "", errors.New("请填写有效的容器镜像名称（例如 nginx:alpine）")
	}

	exposed, portBindings, err := ParsePortBindings(spec.Ports)
	if err != nil {
		return "", err
	}

	var binds []string
	for _, v := range spec.Volumes {
		v = strings.TrimSpace(v)
		if v == "" {
			continue
		}
		if strings.ContainsAny(v, "\r\n\x00") || !strings.Contains(v, ":") {
			return "", fmt.Errorf("挂载卷格式应为 宿主机目录或卷名:容器内路径[:ro|rw]: %q", v)
		}
		binds = append(binds, v)
	}

	var envClean []string
	for _, kv := range spec.Env {
		kv = strings.TrimSpace(kv)
		if kv == "" {
			continue
		}
		if !strings.Contains(kv, "=") {
			return "", fmt.Errorf("环境变量格式应为 KEY=VALUE: %q", kv)
		}
		envClean = append(envClean, kv)
	}

	restartName := strings.TrimSpace(spec.RestartPolicy)
	if restartName == "" {
		restartName = "unless-stopped"
	}
	switch restartName {
	case "no", "always", "unless-stopped", "on-failure":
	default:
		return "", fmt.Errorf("不支持的重启策略 %q", restartName)
	}

	netMode := strings.TrimSpace(spec.NetworkMode)
	if netMode == "" {
		netMode = "bridge"
	}

	// Ensure image exists locally; pull automatically if missing
	if !c.imageExists(ctx, spec.Image) {
		fmt.Fprintf(logOut, "==> 本地未找到镜像 %s，正在自动拉取...\n", spec.Image)
		if err := c.PullImage(ctx, spec.Image, logOut); err != nil {
			return "", err
		}
	}

	payload := map[string]any{
		"Image":        spec.Image,
		"Env":          envClean,
		"ExposedPorts": exposed,
		"HostConfig": map[string]any{
			"Binds":        binds,
			"PortBindings": portBindings,
			"NetworkMode":  netMode,
			"RestartPolicy": map[string]any{
				"Name": restartName,
			},
		},
	}
	if len(spec.Cmd) > 0 {
		payload["Cmd"] = spec.Cmd
	}
	if spec.MemoryMB > 0 {
		payload["HostConfig"].(map[string]any)["Memory"] = spec.MemoryMB * 1024 * 1024
	}

	createPath := "/containers/create"
	if spec.Name != "" {
		createPath += "?name=" + url.QueryEscape(spec.Name)
	}
	fmt.Fprintf(logOut, "==> 正在创建容器 (image=%s, name=%s)...\n", spec.Image, spec.Name)
	resp, err := c.do(ctx, http.MethodPost, createPath, payload, 30*time.Second)
	if err != nil {
		return "", err
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusCreated && resp.StatusCode != http.StatusOK {
		return "", decodeDockerError(resp)
	}

	var created struct {
		ID string `json:"Id"`
	}
	if err := json.NewDecoder(resp.Body).Decode(&created); err != nil {
		return "", err
	}

	fmt.Fprintf(logOut, "==> 正在启动容器 %s...\n", created.ID[:min(12, len(created.ID))])
	if err := c.ContainerAction(ctx, created.ID, "start"); err != nil {
		return created.ID, err
	}
	fmt.Fprintln(logOut, "==> 容器创建并启动成功！")
	return created.ID, nil
}

func (c *Client) ContainerAction(ctx context.Context, id, action string) error {
	if err := ValidateContainerID(id); err != nil {
		return err
	}
	switch action {
	case "start", "stop", "restart", "pause", "unpause", "kill":
	default:
		return fmt.Errorf("不支持的容器操作 %q", action)
	}
	resp, err := c.do(ctx, http.MethodPost, "/containers/"+url.PathEscape(id)+"/"+action, nil, 30*time.Second)
	if err != nil {
		return err
	}
	defer resp.Body.Close()
	// 204 = acted, 304 = already in target state
	if resp.StatusCode == http.StatusNoContent || resp.StatusCode == http.StatusNotModified || resp.StatusCode == http.StatusOK {
		return nil
	}
	return decodeDockerError(resp)
}

func (c *Client) RemoveContainer(ctx context.Context, id string, force, removeVolumes bool) error {
	if err := ValidateContainerID(id); err != nil {
		return err
	}
	q := fmt.Sprintf("?force=%t&v=%t", force, removeVolumes)
	resp, err := c.do(ctx, http.MethodDelete, "/containers/"+url.PathEscape(id)+q, nil, 25*time.Second)
	if err != nil {
		return err
	}
	defer resp.Body.Close()
	if resp.StatusCode == http.StatusNoContent || resp.StatusCode == http.StatusOK {
		return nil
	}
	return decodeDockerError(resp)
}

func (c *Client) ContainerLogs(ctx context.Context, id string, tail int, timestamps bool) (string, error) {
	if err := ValidateContainerID(id); err != nil {
		return "", err
	}
	if tail <= 0 || tail > 2000 {
		tail = 200
	}
	q := fmt.Sprintf("?stdout=1&stderr=1&tail=%d&timestamps=%t", tail, timestamps)
	resp, err := c.do(ctx, http.MethodGet, "/containers/"+url.PathEscape(id)+"/logs"+q, nil, 15*time.Second)
	if err != nil {
		return "", err
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		return "", decodeDockerError(resp)
	}
	raw, err := io.ReadAll(io.LimitReader(resp.Body, 2*1024*1024))
	if err != nil {
		return "", err
	}
	return DemuxDockerLogs(raw), nil
}

// DemuxDockerLogs strips Docker's 8-byte multiplexed stdout/stderr frame headers when Tty=false,
// while returning raw UTF-8 output unchanged when Tty=true.
func DemuxDockerLogs(raw []byte) string {
	if len(raw) < 8 {
		return string(raw)
	}
	// Multiplexed header format: [stream_type (0|1|2), 0, 0, 0, uint32_be(size)]
	if raw[0] <= 2 && raw[1] == 0 && raw[2] == 0 && raw[3] == 0 {
		var out bytes.Buffer
		pos := 0
		validFrames := 0
		for pos+8 <= len(raw) {
			streamType := raw[pos]
			if streamType > 2 || raw[pos+1] != 0 || raw[pos+2] != 0 || raw[pos+3] != 0 {
				break
			}
			frameLen := int(binary.BigEndian.Uint32(raw[pos+4 : pos+8]))
			pos += 8
			if frameLen < 0 || pos+frameLen > len(raw) {
				// Partial trailing frame
				out.Write(raw[pos:])
				validFrames++
				pos = len(raw)
				break
			}
			out.Write(raw[pos : pos+frameLen])
			pos += frameLen
			validFrames++
		}
		if validFrames > 0 && pos == len(raw) {
			return out.String()
		}
	}
	return string(raw)
}

// --- Images ---

type ImageSummary struct {
	ID         string   `json:"id"`
	ShortID    string   `json:"short_id"`
	Tags       []string `json:"tags"`
	Size       int64    `json:"size"`
	Created    int64    `json:"created"`
	Containers int      `json:"containers"`
}

func (c *Client) imageExists(ctx context.Context, ref string) bool {
	resp, err := c.do(ctx, http.MethodGet, "/images/"+url.PathEscape(ref)+"/json", nil, 5*time.Second)
	if err != nil {
		return false
	}
	defer resp.Body.Close()
	return resp.StatusCode == http.StatusOK
}

func (c *Client) ListImages(ctx context.Context) ([]ImageSummary, error) {
	resp, err := c.do(ctx, http.MethodGet, "/images/json", nil, 10*time.Second)
	if err != nil {
		return nil, err
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		return nil, decodeDockerError(resp)
	}

	var raw []struct {
		ID         string   `json:"Id"`
		RepoTags   []string `json:"RepoTags"`
		Size       int64    `json:"Size"`
		Created    int64    `json:"Created"`
		Containers int      `json:"Containers"`
	}
	if err := json.NewDecoder(resp.Body).Decode(&raw); err != nil {
		return nil, err
	}

	out := make([]ImageSummary, 0, len(raw))
	for _, im := range raw {
		cleanID := strings.TrimPrefix(im.ID, "sha256:")
		short := cleanID
		if len(short) > 12 {
			short = short[:12]
		}
		tags := im.RepoTags
		if len(tags) == 0 {
			tags = []string{"<none>:<none>"}
		}
		out = append(out, ImageSummary{
			ID:         im.ID,
			ShortID:    short,
			Tags:       tags,
			Size:       im.Size,
			Created:    im.Created,
			Containers: im.Containers,
		})
	}
	return out, nil
}

func splitImageRef(ref string) (fromImage, tag string) {
	ref = strings.TrimSpace(ref)
	if strings.Contains(ref, "@sha256:") {
		return ref, ""
	}
	lastSlash := strings.LastIndex(ref, "/")
	lastColon := strings.LastIndex(ref, ":")
	if lastColon > lastSlash {
		return ref[:lastColon], ref[lastColon+1:]
	}
	return ref, "latest"
}

func (c *Client) PullImage(ctx context.Context, ref string, logOut io.Writer) error {
	if logOut == nil {
		logOut = io.Discard
	}
	ref = strings.TrimSpace(ref)
	if ref == "" || strings.ContainsAny(ref, " \t\r\n") {
		return errors.New("镜像名称不能为空")
	}
	fromImg, tag := splitImageRef(ref)
	q := url.Values{}
	q.Set("fromImage", fromImg)
	if tag != "" {
		q.Set("tag", tag)
	}

	resp, err := c.do(ctx, http.MethodPost, "/images/create?"+q.Encode(), nil, 15*time.Minute)
	if err != nil {
		return err
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		return decodeDockerError(resp)
	}

	scanner := bufio.NewScanner(resp.Body)
	lastStatusByID := make(map[string]string)
	for scanner.Scan() {
		line := scanner.Bytes()
		var evt struct {
			ID          string `json:"id"`
			Status      string `json:"status"`
			Error       string `json:"error"`
			ErrorDetail struct {
				Message string `json:"message"`
			} `json:"errorDetail"`
		}
		if json.Unmarshal(line, &evt) != nil {
			continue
		}
		if evt.Error != "" {
			return errors.New(evt.Error)
		}
		if evt.ErrorDetail.Message != "" {
			return errors.New(evt.ErrorDetail.Message)
		}
		if evt.Status != "" {
			if evt.ID != "" {
				if lastStatusByID[evt.ID] == evt.Status {
					continue
				}
				lastStatusByID[evt.ID] = evt.Status
				fmt.Fprintf(logOut, "  [%s] %s\n", evt.ID, evt.Status)
			} else {
				fmt.Fprintf(logOut, "==> %s\n", evt.Status)
			}
		}
	}
	return scanner.Err()
}

func (c *Client) RemoveImage(ctx context.Context, id string, force bool) error {
	id = strings.TrimSpace(id)
	if id == "" {
		return errors.New("镜像标识不能为空")
	}
	resp, err := c.do(ctx, http.MethodDelete, fmt.Sprintf("/images/%s?force=%t", url.PathEscape(id), force), nil, 20*time.Second)
	if err != nil {
		return err
	}
	defer resp.Body.Close()
	if resp.StatusCode == http.StatusOK || resp.StatusCode == http.StatusNoContent {
		return nil
	}
	return decodeDockerError(resp)
}

func (c *Client) PruneImages(ctx context.Context) (uint64, int, error) {
	resp, err := c.do(ctx, http.MethodPost, "/images/prune", nil, 60*time.Second)
	if err != nil {
		return 0, 0, err
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		return 0, 0, decodeDockerError(resp)
	}
	var out struct {
		ImagesDeleted  []map[string]string `json:"ImagesDeleted"`
		SpaceReclaimed uint64              `json:"SpaceReclaimed"`
	}
	_ = json.NewDecoder(resp.Body).Decode(&out)
	return out.SpaceReclaimed, len(out.ImagesDeleted), nil
}

// --- Networks ---

type NetworkSummary struct {
	ID      string `json:"id"`
	ShortID string `json:"short_id"`
	Name    string `json:"name"`
	Driver  string `json:"driver"`
	Scope   string `json:"scope"`
	Subnet  string `json:"subnet"`
	Gateway string `json:"gateway"`
	BuiltIn bool   `json:"built_in"`
}

func (c *Client) ListNetworks(ctx context.Context) ([]NetworkSummary, error) {
	resp, err := c.do(ctx, http.MethodGet, "/networks", nil, 10*time.Second)
	if err != nil {
		return nil, err
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		return nil, decodeDockerError(resp)
	}

	var raw []struct {
		ID     string `json:"Id"`
		Name   string `json:"Name"`
		Driver string `json:"Driver"`
		Scope  string `json:"Scope"`
		IPAM   struct {
			Config []struct {
				Subnet  string `json:"Subnet"`
				Gateway string `json:"Gateway"`
			} `json:"Config"`
		} `json:"IPAM"`
	}
	if err := json.NewDecoder(resp.Body).Decode(&raw); err != nil {
		return nil, err
	}

	out := make([]NetworkSummary, 0, len(raw))
	for _, nw := range raw {
		short := nw.ID
		if len(short) > 12 {
			short = short[:12]
		}
		var subnet, gw string
		if len(nw.IPAM.Config) > 0 {
			subnet = nw.IPAM.Config[0].Subnet
			gw = nw.IPAM.Config[0].Gateway
		}
		builtIn := nw.Name == "bridge" || nw.Name == "host" || nw.Name == "none"
		out = append(out, NetworkSummary{
			ID:      nw.ID,
			ShortID: short,
			Name:    nw.Name,
			Driver:  nw.Driver,
			Scope:   nw.Scope,
			Subnet:  subnet,
			Gateway: gw,
			BuiltIn: builtIn,
		})
	}
	sort.Slice(out, func(i, j int) bool {
		if out[i].BuiltIn != out[j].BuiltIn {
			return out[i].BuiltIn
		}
		return out[i].Name < out[j].Name
	})
	return out, nil
}

func (c *Client) CreateNetwork(ctx context.Context, name, driver, subnet, gateway string) (string, error) {
	name = strings.TrimSpace(name)
	if !containerNameRe.MatchString(name) {
		return "", fmt.Errorf("非法的网络名称 %q", name)
	}
	if driver == "" {
		driver = "bridge"
	}
	payload := map[string]any{
		"Name":           name,
		"Driver":         driver,
		"CheckDuplicate": true,
	}
	if strings.TrimSpace(subnet) != "" {
		if _, _, err := net.ParseCIDR(strings.TrimSpace(subnet)); err != nil {
			return "", fmt.Errorf("非法的子网 CIDR 格式 %q: %w", subnet, err)
		}
		cfg := map[string]string{"Subnet": strings.TrimSpace(subnet)}
		if strings.TrimSpace(gateway) != "" {
			if net.ParseIP(strings.TrimSpace(gateway)) == nil {
				return "", fmt.Errorf("非法的网关 IP %q", gateway)
			}
			cfg["Gateway"] = strings.TrimSpace(gateway)
		}
		payload["IPAM"] = map[string]any{
			"Config": []map[string]string{cfg},
		}
	}
	resp, err := c.do(ctx, http.MethodPost, "/networks/create", payload, 15*time.Second)
	if err != nil {
		return "", err
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusCreated && resp.StatusCode != http.StatusOK {
		return "", decodeDockerError(resp)
	}
	var res struct {
		ID string `json:"Id"`
	}
	_ = json.NewDecoder(resp.Body).Decode(&res)
	return res.ID, nil
}

func (c *Client) RemoveNetwork(ctx context.Context, id string) error {
	id = strings.TrimSpace(id)
	if id == "bridge" || id == "host" || id == "none" {
		return errors.New("禁止删除 Docker 系统内置网络 (bridge / host / none)")
	}
	resp, err := c.do(ctx, http.MethodDelete, "/networks/"+url.PathEscape(id), nil, 15*time.Second)
	if err != nil {
		return err
	}
	defer resp.Body.Close()
	if resp.StatusCode == http.StatusNoContent || resp.StatusCode == http.StatusOK {
		return nil
	}
	return decodeDockerError(resp)
}

// --- Volumes ---

type VolumeSummary struct {
	Name       string            `json:"name"`
	Driver     string            `json:"driver"`
	Mountpoint string            `json:"mountpoint"`
	CreatedAt  string            `json:"created_at"`
	Labels     map[string]string `json:"labels,omitempty"`
}

func (c *Client) ListVolumes(ctx context.Context) ([]VolumeSummary, error) {
	resp, err := c.do(ctx, http.MethodGet, "/volumes", nil, 10*time.Second)
	if err != nil {
		return nil, err
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		return nil, decodeDockerError(resp)
	}
	var raw struct {
		Volumes []struct {
			Name       string            `json:"Name"`
			Driver     string            `json:"Driver"`
			Mountpoint string            `json:"Mountpoint"`
			CreatedAt  string            `json:"CreatedAt"`
			Labels     map[string]string `json:"Labels"`
		} `json:"Volumes"`
	}
	if err := json.NewDecoder(resp.Body).Decode(&raw); err != nil {
		return nil, err
	}
	out := make([]VolumeSummary, 0, len(raw.Volumes))
	for _, v := range raw.Volumes {
		out = append(out, VolumeSummary{
			Name:       v.Name,
			Driver:     v.Driver,
			Mountpoint: v.Mountpoint,
			CreatedAt:  v.CreatedAt,
			Labels:     v.Labels,
		})
	}
	sort.Slice(out, func(i, j int) bool { return out[i].Name < out[j].Name })
	return out, nil
}

func (c *Client) CreateVolume(ctx context.Context, name, driver string) error {
	name = strings.TrimSpace(name)
	if !containerNameRe.MatchString(name) {
		return fmt.Errorf("非法的存储卷名称 %q", name)
	}
	if driver == "" {
		driver = "local"
	}
	resp, err := c.do(ctx, http.MethodPost, "/volumes/create", map[string]any{
		"Name":   name,
		"Driver": driver,
	}, 15*time.Second)
	if err != nil {
		return err
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusCreated && resp.StatusCode != http.StatusOK {
		return decodeDockerError(resp)
	}
	return nil
}

func (c *Client) RemoveVolume(ctx context.Context, name string, force bool) error {
	name = strings.TrimSpace(name)
	if name == "" {
		return errors.New("存储卷名称不能为空")
	}
	resp, err := c.do(ctx, http.MethodDelete, fmt.Sprintf("/volumes/%s?force=%t", url.PathEscape(name), force), nil, 15*time.Second)
	if err != nil {
		return err
	}
	defer resp.Body.Close()
	if resp.StatusCode == http.StatusNoContent || resp.StatusCode == http.StatusOK {
		return nil
	}
	return decodeDockerError(resp)
}

func (c *Client) PruneVolumes(ctx context.Context) (uint64, int, error) {
	resp, err := c.do(ctx, http.MethodPost, "/volumes/prune", nil, 30*time.Second)
	if err != nil {
		return 0, 0, err
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		return 0, 0, decodeDockerError(resp)
	}
	var out struct {
		VolumesDeleted []string `json:"VolumesDeleted"`
		SpaceReclaimed uint64   `json:"SpaceReclaimed"`
	}
	_ = json.NewDecoder(resp.Body).Decode(&out)
	return out.SpaceReclaimed, len(out.VolumesDeleted), nil
}
