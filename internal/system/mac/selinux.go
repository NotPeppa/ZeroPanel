package mac

import (
	"context"
	osexec "os/exec"
	"strconv"
	"strings"
	"time"

	"github.com/NotPeppa/ZeroPanel/internal/system"
	sysExec "github.com/NotPeppa/ZeroPanel/internal/system/exec"
)

func Detect(runner *sysExec.Runner) system.MAC {
	if _, err := osexec.LookPath("getenforce"); err == nil {
		if res, err := runner.Run(context.Background(), 5*time.Second, "getenforce"); err == nil {
			mode := strings.ToLower(strings.TrimSpace(res.Stdout))
			if mode == "enforcing" || mode == "permissive" || mode == "disabled" {
				return &selinuxMAC{runner: runner, mode: mode}
			}
		}
	}
	return &noopMAC{}
}

type selinuxMAC struct {
	runner *sysExec.Runner
	mode   string
}

func (m *selinuxMAC) Name() string    { return "selinux" }
func (m *selinuxMAC) Mode() string    { return m.mode }
func (m *selinuxMAC) Enforcing() bool { return m.mode == "enforcing" }

func (m *selinuxMAC) AllowHTTPPort(port int) error {
	return m.AllowPort(port, "tcp", "http_port_t")
}

func (m *selinuxMAC) AllowPort(port int, proto, selinuxType string) error {
	if _, err := osexec.LookPath("semanage"); err != nil {
		return nil
	}
	if proto == "" {
		proto = "tcp"
	}
	if selinuxType == "" {
		selinuxType = "http_port_t"
	}
	ctx := context.Background()
	portStr := strconv.Itoa(port)
	if _, err := m.runner.Run(ctx, 30*time.Second, "semanage", "port", "-a", "-t", selinuxType, "-p", proto, portStr); err != nil {
		_, err2 := m.runner.Run(ctx, 30*time.Second, "semanage", "port", "-m", "-t", selinuxType, "-p", proto, portStr)
		return err2
	}
	return nil
}

func (m *selinuxMAC) SetFileContext(targetPath, selinuxType string, recursive bool) error {
	ctx := context.Background()
	pattern := targetPath
	if recursive {
		pattern = strings.TrimRight(targetPath, "/") + "(/.*)?"
	}
	if _, err := osexec.LookPath("semanage"); err == nil {
		if _, err := m.runner.Run(ctx, 30*time.Second, "semanage", "fcontext", "-a", "-t", selinuxType, pattern); err != nil {
			_, _ = m.runner.Run(ctx, 30*time.Second, "semanage", "fcontext", "-m", "-t", selinuxType, pattern)
		}
	}
	if _, err := osexec.LookPath("restorecon"); err == nil {
		args := []string{"-v"}
		if recursive {
			args = append(args, "-R")
		}
		args = append(args, targetPath)
		_, err := m.runner.Run(ctx, 30*time.Second, "restorecon", args...)
		return err
	}
	return nil
}

func (m *selinuxMAC) SetBoolean(name string, on bool) error {
	val := "off"
	if on {
		val = "on"
	}
	_, err := m.runner.Run(context.Background(), 30*time.Second, "setsebool", "-P", name, val)
	return err
}

func (m *selinuxMAC) GetBooleans(names []string) map[string]bool {
	out := make(map[string]bool, len(names))
	if _, err := osexec.LookPath("getsebool"); err != nil {
		return out
	}
	for _, n := range names {
		if res, err := m.runner.Run(context.Background(), 5*time.Second, "getsebool", n); err == nil {
			out[n] = strings.HasSuffix(strings.TrimSpace(res.Stdout), "--> on")
		}
	}
	return out
}

type noopMAC struct{}

func (m *noopMAC) Name() string                                                     { return "none" }
func (m *noopMAC) Mode() string                                                     { return "none" }
func (m *noopMAC) Enforcing() bool                                                  { return false }
func (m *noopMAC) AllowHTTPPort(port int) error                                     { return nil }
func (m *noopMAC) AllowPort(port int, proto, selinuxType string) error              { return nil }
func (m *noopMAC) SetFileContext(targetPath, selinuxType string, recursive bool) error { return nil }
func (m *noopMAC) SetBoolean(name string, on bool) error                            { return nil }
func (m *noopMAC) GetBooleans(names []string) map[string]bool                       { return map[string]bool{} }
