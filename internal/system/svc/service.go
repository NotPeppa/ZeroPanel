package svc

import (
	"bytes"
	"context"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"time"

	"github.com/NotPeppa/ZeroPanel/internal/system"
	sysExec "github.com/NotPeppa/ZeroPanel/internal/system/exec"
)

func sanitizeUnitField(s string) string {
	return strings.NewReplacer("\r", " ", "\n", " ", "\x00", "").Replace(s)
}

// RenderSystemdUnit renders a systemd unit file matching §10.3 of the design spec.
func RenderSystemdUnit(spec system.ServiceSpec) string {
	desc := sanitizeUnitField(spec.Description)
	if desc == "" {
		desc = sanitizeUnitField(spec.Name)
	}
	execLine := sanitizeUnitField(spec.Binary)
	if len(spec.Args) > 0 {
		cleanArgs := make([]string, len(spec.Args))
		for i, a := range spec.Args {
			cleanArgs[i] = sanitizeUnitField(a)
		}
		execLine = execLine + " " + strings.Join(cleanArgs, " ")
	}
	var b bytes.Buffer
	fmt.Fprintf(&b, "[Unit]\n")
	fmt.Fprintf(&b, "Description=%s\n", desc)
	fmt.Fprintf(&b, "After=network-online.target\n")
	fmt.Fprintf(&b, "Wants=network-online.target\n\n")
	fmt.Fprintf(&b, "[Service]\n")
	if spec.User != "" {
		fmt.Fprintf(&b, "User=%s\n", sanitizeUnitField(spec.User))
	}
	if spec.Group != "" {
		fmt.Fprintf(&b, "Group=%s\n", sanitizeUnitField(spec.Group))
	}
	if spec.WorkingDir != "" {
		fmt.Fprintf(&b, "WorkingDirectory=%s\n", sanitizeUnitField(spec.WorkingDir))
	}
	if spec.EnvFile != "" {
		fmt.Fprintf(&b, "EnvironmentFile=-%s\n", sanitizeUnitField(spec.EnvFile))
	}
	fmt.Fprintf(&b, "ExecStart=%s\n", execLine)
	if spec.User != "" && spec.LogPath != "" {
		fmt.Fprintf(&b, "StandardOutput=append:%s\n", sanitizeUnitField(spec.LogPath))
		fmt.Fprintf(&b, "StandardError=append:%s\n", sanitizeUnitField(spec.LogPath))
	}
	fmt.Fprintf(&b, "Restart=always\n")
	fmt.Fprintf(&b, "RestartSec=3\n")
	fmt.Fprintf(&b, "LimitNOFILE=65535\n\n")
	fmt.Fprintf(&b, "[Install]\n")
	fmt.Fprintf(&b, "WantedBy=multi-user.target\n")
	return b.String()
}

// RenderOpenRCScript renders an OpenRC init script using supervise-daemon matching §10.3.
func RenderOpenRCScript(spec system.ServiceSpec) string {
	argsStr := strings.Join(spec.Args, " ")
	logPath := spec.LogPath
	if logPath == "" {
		logPath = fmt.Sprintf("/var/log/%s/stdout.log", spec.Name)
	}
	var b bytes.Buffer
	fmt.Fprintf(&b, "#!/sbin/openrc-run\n")
	fmt.Fprintf(&b, "name=%q\n", sanitizeUnitField(spec.Name))
	fmt.Fprintf(&b, "command=%q\n", sanitizeUnitField(spec.Binary))
	fmt.Fprintf(&b, "command_args=%q\n", sanitizeUnitField(argsStr))
	if spec.User != "" {
		ug := sanitizeUnitField(spec.User)
		if spec.Group != "" {
			ug = ug + ":" + sanitizeUnitField(spec.Group)
		}
		fmt.Fprintf(&b, "command_user=%q\n", ug)
	}
	if spec.WorkingDir != "" {
		fmt.Fprintf(&b, "directory=%q\n", sanitizeUnitField(spec.WorkingDir))
	}
	fmt.Fprintf(&b, "supervisor=\"supervise-daemon\"\n")
	fmt.Fprintf(&b, "respawn_delay=3\n")
	fmt.Fprintf(&b, "output_log=%q\n", sanitizeUnitField(logPath))
	fmt.Fprintf(&b, "error_log=%q\n\n", sanitizeUnitField(logPath))
	if spec.EnvFile != "" || spec.RuntimeDirectory != "" {
		fmt.Fprintf(&b, "start_pre() {\n")
	}
	if spec.RuntimeDirectory != "" {
		owner := spec.User
		if spec.Group != "" {
			owner += ":" + spec.Group
		}
		fmt.Fprintf(&b, "    checkpath -d -m 0750 -o %q %q || return 1\n", sanitizeUnitField(owner), sanitizeUnitField(spec.RuntimeDirectory))
	}
	if spec.EnvFile != "" {
		envFile := sanitizeUnitField(spec.EnvFile)
		fmt.Fprintf(&b, "    if [ -f %q ]; then\n", envFile)
		fmt.Fprintf(&b, "        while IFS= read -r _zp_line || [ -n \"$_zp_line\" ]; do\n")
		fmt.Fprintf(&b, "            case \"$_zp_line\" in ''|'#'*) continue ;; *=*) _zp_k=${_zp_line%%%%=*}; _zp_v=${_zp_line#*=}; export \"$_zp_k=$_zp_v\" ;; esac\n")
		fmt.Fprintf(&b, "        done < %q\n", envFile)
		fmt.Fprintf(&b, "    fi\n")
	}
	if spec.EnvFile != "" || spec.RuntimeDirectory != "" {
		fmt.Fprintf(&b, "}\n\n")
	}
	fmt.Fprintf(&b, "depend() {\n")
	fmt.Fprintf(&b, "    need net\n")
	fmt.Fprintf(&b, "    after firewall\n")
	fmt.Fprintf(&b, "}\n")
	return b.String()
}

func NewManager(initSystem string, runner *sysExec.Runner) system.ServiceManager {
	switch initSystem {
	case "systemd":
		return &systemdManager{runner: runner, unitDir: "/etc/systemd/system"}
	case "openrc":
		return &openrcManager{runner: runner, initDir: "/etc/init.d"}
	default:
		return &noopManager{}
	}
}

// --- systemd ---

type systemdManager struct {
	runner  *sysExec.Runner
	unitDir string
}

func (m *systemdManager) Name() string { return "systemd" }

func (m *systemdManager) unitPath(name string) string {
	return filepath.Join(m.unitDir, name+".service")
}

func (m *systemdManager) Install(spec system.ServiceSpec) error {
	content := RenderSystemdUnit(spec)
	if err := os.MkdirAll(m.unitDir, 0o755); err != nil {
		return err
	}
	path := m.unitPath(spec.Name)
	tmp := path + ".tmp"
	if err := os.WriteFile(tmp, []byte(content), 0o644); err != nil {
		return err
	}
	if err := os.Rename(tmp, path); err != nil {
		_ = os.Remove(tmp)
		return err
	}
	_, err := m.runner.Run(context.Background(), 15*time.Second, "systemctl", "daemon-reload")
	return err
}

func (m *systemdManager) Uninstall(name string) error {
	_ = m.Stop(name)
	_ = m.Disable(name)
	_ = os.Remove(m.unitPath(name))
	_, _ = m.runner.Run(context.Background(), 15*time.Second, "systemctl", "daemon-reload")
	return nil
}

func (m *systemdManager) Start(name string) error {
	_, err := m.runner.Run(context.Background(), 30*time.Second, "systemctl", "start", name+".service")
	return err
}

func (m *systemdManager) Stop(name string) error {
	_, err := m.runner.Run(context.Background(), 30*time.Second, "systemctl", "stop", name+".service")
	return err
}

func (m *systemdManager) Restart(name string) error {
	_, err := m.runner.Run(context.Background(), 30*time.Second, "systemctl", "restart", name+".service")
	return err
}

func (m *systemdManager) Reload(name string) error {
	_, err := m.runner.Run(context.Background(), 30*time.Second, "systemctl", "reload", name+".service")
	return err
}

func (m *systemdManager) Enable(name string) error {
	_, err := m.runner.Run(context.Background(), 15*time.Second, "systemctl", "enable", name+".service")
	return err
}

func (m *systemdManager) Disable(name string) error {
	_, err := m.runner.Run(context.Background(), 15*time.Second, "systemctl", "disable", name+".service")
	return err
}

func (m *systemdManager) Status(name string) (system.ServiceStatus, error) {
	st := system.ServiceStatus{Name: name}
	if res, err := m.runner.Run(context.Background(), 10*time.Second, "systemctl", "is-active", name+".service"); err == nil {
		out := strings.TrimSpace(res.Stdout)
		st.Running = out == "active"
		st.Summary = out
	} else if res != nil {
		st.Summary = strings.TrimSpace(res.Stdout)
	}
	if res, err := m.runner.Run(context.Background(), 10*time.Second, "systemctl", "is-enabled", name+".service"); err == nil {
		st.Enabled = strings.TrimSpace(res.Stdout) == "enabled"
	}
	return st, nil
}

func (m *systemdManager) List() ([]system.ServiceStatus, error) {
	res, err := m.runner.Run(context.Background(), 15*time.Second,
		"systemctl", "show", "--all", "--property=Id,ActiveState,SubState,FragmentPath,SourcePath", "*.service")
	if err != nil {
		return nil, err
	}
	var out []system.ServiceStatus
	for _, block := range strings.Split(res.Stdout, "\n\n") {
		props := map[string]string{}
		for _, line := range strings.Split(block, "\n") {
			key, value, ok := strings.Cut(line, "=")
			if ok {
				props[key] = value
			}
		}
		if !strings.HasSuffix(props["Id"], ".service") {
			continue
		}
		path := props["FragmentPath"]
		if props["SourcePath"] != "" {
			path = props["SourcePath"]
		}
		out = append(out, system.ServiceStatus{
			Name:    strings.TrimSuffix(props["Id"], ".service"),
			Running: props["SubState"] == "running",
			Summary: props["ActiveState"] + "/" + props["SubState"],
			Origin:  m.fileOrigin(path),
		})
	}
	return out, nil
}

// Classify the effective definition, not the service account or an enablement symlink.
func (m *systemdManager) fileOrigin(path string) string {
	if path == "" {
		return "unknown"
	}
	if resolved, err := filepath.EvalSymlinks(path); err == nil {
		path = resolved
	}
	if strings.HasPrefix(path, "/usr/lib/systemd/") || strings.HasPrefix(path, "/lib/systemd/") || strings.HasPrefix(path, "/run/systemd/") {
		return "system"
	}
	// Local units and legacy init scripts may still belong to a distro package.
	if bin, err := exec.LookPath("dpkg-query"); err == nil {
		res, err := m.runner.Run(context.Background(), 3*time.Second, bin, "-S", path)
		if err == nil {
			return "system"
		}
		if res != nil && strings.Contains(res.Stderr, "no path found matching pattern") {
			return "user"
		}
		return "unknown"
	}
	if bin, err := exec.LookPath("rpm"); err == nil {
		res, err := m.runner.Run(context.Background(), 3*time.Second, bin, "-qf", path)
		if err == nil {
			return "system"
		}
		if res != nil && strings.Contains(res.Stdout+res.Stderr, "not owned by any package") {
			return "user"
		}
		return "unknown"
	}
	if strings.HasPrefix(path, "/usr/local/") || strings.HasPrefix(path, "/etc/systemd/system/") || strings.HasPrefix(path, "/opt/") {
		return "user"
	}
	return "unknown"
}

func (m *systemdManager) Logs(name string, lines int) (string, error) {
	if lines <= 0 || lines > 1000 {
		lines = 100
	}
	res, err := m.runner.Run(context.Background(), 10*time.Second,
		"journalctl", "-u", name+".service", "-n", fmt.Sprintf("%d", lines), "--no-pager", "--output=short-iso")
	if err != nil {
		return "", err
	}
	return res.Stdout, nil
}

// --- OpenRC ---

type openrcManager struct {
	runner  *sysExec.Runner
	initDir string
}

func (m *openrcManager) Name() string { return "openrc" }

func (m *openrcManager) scriptPath(name string) string {
	return filepath.Join(m.initDir, name)
}

func (m *openrcManager) Install(spec system.ServiceSpec) error {
	content := RenderOpenRCScript(spec)
	if err := os.MkdirAll(m.initDir, 0o755); err != nil {
		return err
	}
	if spec.LogPath != "" {
		_ = os.MkdirAll(filepath.Dir(spec.LogPath), 0o750)
	}
	path := m.scriptPath(spec.Name)
	tmp := path + ".tmp"
	if err := os.WriteFile(tmp, []byte(content), 0o755); err != nil {
		return err
	}
	return os.Rename(tmp, path)
}

func (m *openrcManager) Uninstall(name string) error {
	_ = m.Stop(name)
	_ = m.Disable(name)
	_ = os.Remove(m.scriptPath(name))
	return nil
}

func (m *openrcManager) Start(name string) error {
	_, err := m.runner.Run(context.Background(), 30*time.Second, "rc-service", name, "start")
	return err
}

func (m *openrcManager) Stop(name string) error {
	_, err := m.runner.Run(context.Background(), 30*time.Second, "rc-service", name, "stop")
	return err
}

func (m *openrcManager) Restart(name string) error {
	_, err := m.runner.Run(context.Background(), 30*time.Second, "rc-service", name, "restart")
	return err
}

func (m *openrcManager) Reload(name string) error {
	_, err := m.runner.Run(context.Background(), 30*time.Second, "rc-service", name, "reload")
	return err
}

func (m *openrcManager) Enable(name string) error {
	_, err := m.runner.Run(context.Background(), 15*time.Second, "rc-update", "add", name, "default")
	return err
}

func (m *openrcManager) Disable(name string) error {
	_, err := m.runner.Run(context.Background(), 15*time.Second, "rc-update", "del", name, "default")
	return err
}

func (m *openrcManager) Status(name string) (system.ServiceStatus, error) {
	st := system.ServiceStatus{Name: name}
	if res, err := m.runner.Run(context.Background(), 10*time.Second, "rc-service", name, "status"); err == nil {
		st.Running = true
		st.Summary = strings.TrimSpace(res.Stdout)
	} else if res != nil {
		st.Summary = strings.TrimSpace(res.Stdout)
	}
	if res, err := m.runner.Run(context.Background(), 10*time.Second, "rc-update", "show", "default"); err == nil {
		for _, line := range strings.Split(res.Stdout, "\n") {
			fields := strings.Fields(line)
			if len(fields) > 0 && fields[0] == name {
				st.Enabled = true
				break
			}
		}
	}
	return st, nil
}

// Read apk ownership once: both packaged and locally written scripts live in /etc/init.d.
func apkInitScripts(data string) map[string]bool {
	files := map[string]bool{}
	dir := ""
	for _, line := range strings.Split(data, "\n") {
		switch {
		case line == "":
			dir = ""
		case strings.HasPrefix(line, "F:"):
			dir = line[2:]
		case dir == "etc/init.d" && strings.HasPrefix(line, "R:"):
			files[line[2:]] = true
		}
	}
	return files
}

func (m *openrcManager) List() ([]system.ServiceStatus, error) {
	res, err := m.runner.Run(context.Background(), 15*time.Second, "rc-status", "-a")
	if err != nil {
		return nil, err
	}
	data, dbErr := os.ReadFile("/lib/apk/db/installed")
	packaged := apkInitScripts(string(data))
	var out []system.ServiceStatus
	for _, line := range strings.Split(res.Stdout, "\n") {
		line = strings.TrimSpace(line)
		if line == "" || strings.HasPrefix(line, "Runlevel:") {
			continue
		}
		fields := strings.Fields(line)
		if len(fields) >= 2 && strings.HasSuffix(line, "]") {
			origin := "unknown"
			if dbErr == nil && packaged[fields[0]] {
				origin = "system"
			} else if dbErr == nil {
				if _, err := os.Stat(m.scriptPath(fields[0])); err == nil {
					origin = "user"
				}
			}
			state := strings.Trim(fields[len(fields)-1], "[]")
			out = append(out, system.ServiceStatus{
				Name:    fields[0],
				Origin:  origin,
				Running: state == "started",
				Summary: state,
			})
		}
	}
	return out, nil
}

// Logs reads OpenRC service log files directly (§16: Alpine OpenRC has no journald).
func (m *openrcManager) Logs(name string, lines int) (string, error) {
	if lines <= 0 || lines > 1000 {
		lines = 100
	}
	candidates := []string{
		filepath.Join("/var/log", name, "stdout.log"),
		filepath.Join("/var/log", name+".log"),
		filepath.Join("/var/log", name, name+".log"),
		"/var/log/messages",
	}
	for _, p := range candidates {
		raw, err := os.ReadFile(p)
		if err != nil {
			continue
		}
		all := strings.Split(strings.TrimRight(string(raw), "\n"), "\n")
		if p == "/var/log/messages" {
			var filtered []string
			for _, l := range all {
				if strings.Contains(l, name) {
					filtered = append(filtered, l)
				}
			}
			all = filtered
		}
		if len(all) > lines {
			all = all[len(all)-lines:]
		}
		return strings.Join(all, "\n"), nil
	}
	return "(未找到该 OpenRC 服务的日志文件)", nil
}

// --- noop fallback (containers without init / macOS local dev) ---

type noopManager struct{}

func (m *noopManager) Name() string                          { return "none" }
func (m *noopManager) Install(spec system.ServiceSpec) error { return nil }
func (m *noopManager) Uninstall(name string) error           { return nil }
func (m *noopManager) Start(name string) error {
	return fmt.Errorf("no init system detected; run 'zp serve' directly")
}
func (m *noopManager) Stop(name string) error    { return fmt.Errorf("no init system detected") }
func (m *noopManager) Restart(name string) error { return fmt.Errorf("no init system detected") }
func (m *noopManager) Reload(name string) error  { return fmt.Errorf("no init system detected") }
func (m *noopManager) Enable(name string) error  { return nil }
func (m *noopManager) Disable(name string) error { return nil }
func (m *noopManager) Status(name string) (system.ServiceStatus, error) {
	return system.ServiceStatus{Name: name, Summary: "unmanaged"}, nil
}
func (m *noopManager) List() ([]system.ServiceStatus, error) { return nil, nil }
func (m *noopManager) Logs(name string, lines int) (string, error) {
	return fmt.Sprintf("(当前环境无 systemd/OpenRC，无法读取 %s 服务日志)", name), nil
}
