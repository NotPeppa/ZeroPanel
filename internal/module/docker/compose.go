package docker

import (
	"context"
	"errors"
	"fmt"
	"io"
	"os"
	osexec "os/exec"
	"path/filepath"
	"regexp"
	"strings"
	"time"

	"gopkg.in/yaml.v3"

	"github.com/NotPeppa/ZeroPanel/internal/store"
)

var composeProjectNameRe = regexp.MustCompile(`^[a-z0-9][a-z0-9_-]{0,47}$`)

type ComposeProjectView struct {
	store.ComposeProject
	RunningCount int      `json:"running_count"`
	TotalCount   int      `json:"total_count"`
	Services     []string `json:"services"`
}

func ValidateComposeProject(name, ymlText string) ([]string, error) {
	name = strings.ToLower(strings.TrimSpace(name))
	if !composeProjectNameRe.MatchString(name) {
		return nil, fmt.Errorf("项目名称 %q 不合法（仅允许小写字母、数字、下划线与连字符，长度 1–48）", name)
	}
	ymlText = strings.TrimSpace(ymlText)
	if ymlText == "" {
		return nil, errors.New("compose.yaml 内容不能为空")
	}

	var parsed struct {
		Services map[string]any `yaml:"services"`
	}
	if err := yaml.Unmarshal([]byte(ymlText), &parsed); err != nil {
		return nil, fmt.Errorf("compose.yaml 语法解析失败: %w", err)
	}
	if len(parsed.Services) == 0 {
		return nil, errors.New("compose.yaml 中至少需要定义一个 services 服务条目")
	}
	services := make([]string, 0, len(parsed.Services))
	for k := range parsed.Services {
		services = append(services, k)
	}
	return services, nil
}

func ExtractComposeServiceNames(ymlText string) []string {
	var parsed struct {
		Services map[string]any `yaml:"services"`
	}
	if yaml.Unmarshal([]byte(ymlText), &parsed) != nil {
		return nil
	}
	out := make([]string, 0, len(parsed.Services))
	for k := range parsed.Services {
		out = append(out, k)
	}
	return out
}

func (m *Module) composeBaseDir() string {
	if m.opts.ComposeDir != "" {
		return m.opts.ComposeDir
	}
	if os.Geteuid() == 0 {
		return "/opt/zeropanel/compose"
	}
	return filepath.Join(m.cfg.Paths.DataDir, "compose")
}

func (m *Module) writeComposeFiles(proj *store.ComposeProject) error {
	if err := os.MkdirAll(proj.DirPath, 0o750); err != nil {
		return err
	}
	ymlPath := filepath.Join(proj.DirPath, "compose.yaml")
	if err := os.WriteFile(ymlPath, []byte(proj.ComposeYML), 0o640); err != nil {
		return err
	}
	envPath := filepath.Join(proj.DirPath, ".env")
	if strings.TrimSpace(proj.EnvContent) != "" {
		if err := os.WriteFile(envPath, []byte(proj.EnvContent), 0o600); err != nil {
			return err
		}
	} else {
		_ = os.Remove(envPath)
	}
	return nil
}

func detectComposeCLI() (bin string, baseArgs []string, version string, ok bool) {
	if dockerBin, err := osexec.LookPath("docker"); err == nil {
		ctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
		defer cancel()
		out, err := osexec.CommandContext(ctx, dockerBin, "compose", "version", "--short").Output()
		if err == nil {
			return dockerBin, []string{"compose"}, strings.TrimSpace(string(out)), true
		}
	}
	if legacyBin, err := osexec.LookPath("docker-compose"); err == nil {
		ctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
		defer cancel()
		out, _ := osexec.CommandContext(ctx, legacyBin, "version", "--short").Output()
		return legacyBin, nil, strings.TrimSpace(string(out)), true
	}
	return "", nil, "", false
}

func (m *Module) executeComposeAction(ctx context.Context, proj *store.ComposeProject, action string, logOut io.Writer) error {
	if logOut == nil {
		logOut = io.Discard
	}
	if err := m.writeComposeFiles(proj); err != nil {
		return fmt.Errorf("写入 Compose 编排文件失败: %w", err)
	}
	if m.opts.ComposeActionFunc != nil {
		return m.opts.ComposeActionFunc(ctx, proj, action, logOut)
	}
	ymlFile := filepath.Join(proj.DirPath, "compose.yaml")

	var subArgs []string
	switch action {
	case "up":
		subArgs = []string{"up", "-d", "--remove-orphans"}
	case "down":
		subArgs = []string{"down", "--remove-orphans"}
	case "restart":
		subArgs = []string{"restart"}
	case "pull":
		subArgs = []string{"pull"}
	case "stop":
		subArgs = []string{"stop"}
	case "start":
		subArgs = []string{"start"}
	default:
		return fmt.Errorf("不支持的 Compose 动作 %q", action)
	}

	bin, prefix, _, ok := detectComposeCLI()
	if !ok {
		if os.Geteuid() != 0 {
			fmt.Fprintf(logOut, "[dev-mode] Simulated docker compose -p %s -f %s %s\n", proj.Name, ymlFile, strings.Join(subArgs, " "))
			return nil
		}
		return errors.New("当前系统未检测到 docker compose 插件或 docker-compose 命令")
	}

	args := append([]string{}, prefix...)
	args = append(args, "-p", proj.Name, "-f", ymlFile)
	envFile := filepath.Join(proj.DirPath, ".env")
	if _, err := os.Stat(envFile); err == nil {
		args = append(args, "--env-file", envFile)
	}
	args = append(args, subArgs...)

	fmt.Fprintf(logOut, "==> 执行编排命令: %s %s\n", filepath.Base(bin), strings.Join(args, " "))
	cmd := osexec.CommandContext(ctx, bin, args...)
	cmd.Dir = proj.DirPath
	cmd.Stdout = logOut
	cmd.Stderr = logOut
	if m.opts.SocketPath != "" {
		cmd.Env = append(os.Environ(), "DOCKER_HOST=unix://"+m.opts.SocketPath)
	}
	if err := cmd.Run(); err != nil {
		return fmt.Errorf("执行 docker compose %s 失败: %w", action, err)
	}
	fmt.Fprintf(logOut, "==> Compose 项目 %s 执行 %s 完成！\n", proj.Name, action)
	return nil
}
