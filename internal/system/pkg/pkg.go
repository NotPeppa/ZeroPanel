package pkg

import (
	"context"
	"errors"
	"fmt"
	"io"
	"strings"
	"sync"
	"time"

	"github.com/NotPeppa/ZeroPanel/internal/system"
	sysExec "github.com/NotPeppa/ZeroPanel/internal/system/exec"
)

var globalPkgMu sync.Mutex

func NewManager(family string, runner *sysExec.Runner) system.PkgManager {
	switch family {
	case "rhel":
		return &dnfManager{runner: runner}
	case "alpine":
		return &apkManager{runner: runner}
	case "debian":
		return &aptManager{runner: runner}
	default:
		return &noopPkgManager{}
	}
}

type dnfManager struct {
	runner *sysExec.Runner
}

func (m *dnfManager) Name() string { return "dnf" }

func (m *dnfManager) Install(ctx context.Context, pkgs []string, out io.Writer) error {
	if len(pkgs) == 0 {
		return nil
	}
	globalPkgMu.Lock()
	defer globalPkgMu.Unlock()
	args := append([]string{"install", "-y"}, pkgs...)
	_, err := m.runner.RunStream(ctx, 10*time.Minute, out, "dnf", args...)
	return err
}

func (m *dnfManager) Remove(ctx context.Context, pkgs []string, out io.Writer) error {
	if len(pkgs) == 0 {
		return nil
	}
	globalPkgMu.Lock()
	defer globalPkgMu.Unlock()
	args := append([]string{"remove", "-y"}, pkgs...)
	_, err := m.runner.RunStream(ctx, 5*time.Minute, out, "dnf", args...)
	return err
}

func (m *dnfManager) IsInstalled(pkg string) (bool, string, error) {
	res, err := m.runner.Run(context.Background(), 15*time.Second, "rpm", "-q", "--qf", "%{VERSION}-%{RELEASE}", pkg)
	if err != nil {
		return false, "", nil
	}
	return true, strings.TrimSpace(res.Stdout), nil
}

func (m *dnfManager) Available(pattern string) ([]system.PkgInfo, error) {
	globalPkgMu.Lock()
	defer globalPkgMu.Unlock()
	res, err := m.runner.Run(context.Background(), 60*time.Second, "dnf", "-q", "list", "--available", pattern)
	if err != nil {
		return nil, err
	}
	var list []system.PkgInfo
	for _, line := range strings.Split(res.Stdout, "\n") {
		fields := strings.Fields(line)
		if len(fields) >= 2 && !strings.EqualFold(fields[0], "Available") {
			name := strings.Split(fields[0], ".")[0]
			list = append(list, system.PkgInfo{Name: name, Version: fields[1]})
		}
	}
	return list, nil
}

func (m *dnfManager) EnableRepo(repo system.RepoSpec) error {
	return fmt.Errorf("repo %s requires explicit configuration", repo.ID)
}

type apkManager struct {
	runner *sysExec.Runner
}

func (m *apkManager) Name() string { return "apk" }

func (m *apkManager) Install(ctx context.Context, pkgs []string, out io.Writer) error {
	if len(pkgs) == 0 {
		return nil
	}
	globalPkgMu.Lock()
	defer globalPkgMu.Unlock()
	args := append([]string{"add", "--no-cache"}, pkgs...)
	_, err := m.runner.RunStream(ctx, 5*time.Minute, out, "apk", args...)
	return err
}

func (m *apkManager) Remove(ctx context.Context, pkgs []string, out io.Writer) error {
	if len(pkgs) == 0 {
		return nil
	}
	globalPkgMu.Lock()
	defer globalPkgMu.Unlock()
	args := append([]string{"del"}, pkgs...)
	_, err := m.runner.RunStream(ctx, 5*time.Minute, out, "apk", args...)
	return err
}

func (m *apkManager) IsInstalled(pkg string) (bool, string, error) {
	res, err := m.runner.Run(context.Background(), 10*time.Second, "apk", "info", "-e", pkg)
	if err != nil {
		return false, "", nil
	}
	out := strings.TrimSpace(res.Stdout)
	if out == "" {
		return false, "", nil
	}
	return true, out, nil
}

func (m *apkManager) Available(pattern string) ([]system.PkgInfo, error) {
	globalPkgMu.Lock()
	defer globalPkgMu.Unlock()
	res, err := m.runner.Run(context.Background(), 30*time.Second, "apk", "search", "-x", pattern)
	if err != nil {
		return nil, err
	}
	var list []system.PkgInfo
	for _, line := range strings.Split(res.Stdout, "\n") {
		line = strings.TrimSpace(line)
		if line != "" {
			list = append(list, system.PkgInfo{Name: line})
		}
	}
	return list, nil
}

func (m *apkManager) EnableRepo(repo system.RepoSpec) error {
	return nil
}

type aptManager struct {
	runner *sysExec.Runner
}

func (m *aptManager) Name() string { return "apt" }

func (m *aptManager) Install(ctx context.Context, pkgs []string, out io.Writer) error {
	if len(pkgs) == 0 {
		return nil
	}
	globalPkgMu.Lock()
	defer globalPkgMu.Unlock()
	if _, err := m.runner.RunStream(ctx, 3*time.Minute, out, "apt-get", "update", "-q"); err != nil {
		return err
	}
	args := append([]string{"install", "-y", "--no-install-recommends"}, pkgs...)
	_, err := m.runner.RunStream(ctx, 10*time.Minute, out, "apt-get", args...)
	return err
}

func (m *aptManager) Remove(ctx context.Context, pkgs []string, out io.Writer) error {
	if len(pkgs) == 0 {
		return nil
	}
	globalPkgMu.Lock()
	defer globalPkgMu.Unlock()
	args := append([]string{"remove", "-y"}, pkgs...)
	_, err := m.runner.RunStream(ctx, 5*time.Minute, out, "apt-get", args...)
	return err
}

func (m *aptManager) IsInstalled(pkg string) (bool, string, error) {
	res, err := m.runner.Run(context.Background(), 10*time.Second, "dpkg-query", "-W", "-f=${Status}|${Version}", pkg)
	if err != nil {
		return false, "", nil
	}
	parts := strings.SplitN(strings.TrimSpace(res.Stdout), "|", 2)
	if len(parts) == 2 && strings.Contains(parts[0], "install ok installed") {
		return true, parts[1], nil
	}
	return false, "", nil
}

func (m *aptManager) Available(pattern string) ([]system.PkgInfo, error) {
	res, err := m.runner.Run(context.Background(), 30*time.Second, "apt-cache", "pkgnames", pattern)
	if err != nil {
		return nil, err
	}
	var list []system.PkgInfo
	for _, line := range strings.Split(res.Stdout, "\n") {
		line = strings.TrimSpace(line)
		if line != "" {
			list = append(list, system.PkgInfo{Name: line})
		}
	}
	return list, nil
}

func (m *aptManager) EnableRepo(repo system.RepoSpec) error {
	return errors.New("not implemented yet")
}

type noopPkgManager struct{}

func (m *noopPkgManager) Name() string                                              { return "none" }
func (m *noopPkgManager) Install(ctx context.Context, pkgs []string, out io.Writer) error { return errors.New("unsupported pkg manager") }
func (m *noopPkgManager) Remove(ctx context.Context, pkgs []string, out io.Writer) error  { return errors.New("unsupported pkg manager") }
func (m *noopPkgManager) IsInstalled(pkg string) (bool, string, error)              { return false, "", nil }
func (m *noopPkgManager) Available(pattern string) ([]system.PkgInfo, error)        { return nil, nil }
func (m *noopPkgManager) EnableRepo(repo system.RepoSpec) error                     { return errors.New("unsupported pkg manager") }
