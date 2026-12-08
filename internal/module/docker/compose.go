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
	"sort"
	"strings"
	"time"

	"gopkg.in/yaml.v3"

	"github.com/NotPeppa/ZeroPanel/internal/store"
)

var composeProjectNameRe = regexp.MustCompile(`^[a-z0-9][a-z0-9_-]{0,47}$`)

var standardComposeFileNames = []string{
	"compose.yaml",
	"compose.yml",
	"docker-compose.yaml",
	"docker-compose.yml",
}

const (
	maxComposeFileBytes = 512 * 1024
	maxEnvFileBytes     = 128 * 1024
)

type ComposeProjectView struct {
	store.ComposeProject
	IsExternal   bool     `json:"is_external"`
	FileExists   bool     `json:"file_exists"`
	RunningCount int      `json:"running_count"`
	TotalCount   int      `json:"total_count"`
	Services     []string `json:"services"`
}

type DiscoveredComposeProject struct {
	Name         string   `json:"name"`
	DirPath      string   `json:"dir_path"`
	ComposeFile  string   `json:"compose_file"`
	Services     []string `json:"services"`
	RunningCount int      `json:"running_count"`
	TotalCount   int      `json:"total_count"`
	FileReadable bool     `json:"file_readable"`
	HasEnv       bool     `json:"has_env"`
	Source       string   `json:"source"` // "container" | "filesystem"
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
	sort.Strings(out)
	return out
}

func findComposeFileInDir(dir string) string {
	if strings.TrimSpace(dir) == "" {
		return ""
	}
	for _, fn := range standardComposeFileNames {
		cand := filepath.Join(dir, fn)
		if st, err := os.Stat(cand); err == nil && !st.IsDir() {
			return cand
		}
	}
	return ""
}

func resolveComposeFilePath(proj *store.ComposeProject) string {
	if proj == nil {
		return ""
	}
	if cf := strings.TrimSpace(proj.ComposeFile); cf != "" {
		if filepath.IsAbs(cf) {
			return filepath.Clean(cf)
		}
		return filepath.Join(proj.DirPath, cf)
	}
	if found := findComposeFileInDir(proj.DirPath); found != "" {
		return found
	}
	return filepath.Join(proj.DirPath, "compose.yaml")
}

func (m *Module) isExternalComposeProject(proj *store.ComposeProject) bool {
	if proj == nil || strings.TrimSpace(proj.DirPath) == "" {
		return false
	}
	base := filepath.Clean(m.composeBaseDir())
	dir := filepath.Clean(proj.DirPath)
	rel, err := filepath.Rel(base, dir)
	return err != nil || rel == "." || strings.HasPrefix(rel, "..")
}

func readFileLimited(path string, maxBytes int64) (string, error) {
	f, err := os.Open(path)
	if err != nil {
		return "", err
	}
	defer f.Close()
	data, err := io.ReadAll(io.LimitReader(f, maxBytes+1))
	if err != nil {
		return "", err
	}
	if int64(len(data)) > maxBytes {
		return "", fmt.Errorf("文件 %s 体积超过限制 (%d KiB)", path, maxBytes/1024)
	}
	return string(data), nil
}

// syncProjectFromDisk refreshes ComposeYML and EnvContent from the live file on disk if present,
// ensuring external SSH/file-manager edits are always reflected in the panel UI.
func syncProjectFromDisk(proj *store.ComposeProject) bool {
	ymlPath := resolveComposeFilePath(proj)
	proj.ComposeFile = ymlPath
	raw, err := readFileLimited(ymlPath, maxComposeFileBytes)
	if err != nil {
		return false
	}
	proj.ComposeYML = raw
	envPath := filepath.Join(proj.DirPath, ".env")
	if envRaw, envErr := readFileLimited(envPath, maxEnvFileBytes); envErr == nil {
		proj.EnvContent = envRaw
	} else if os.IsNotExist(envErr) {
		proj.EnvContent = ""
	}
	return true
}

func sanitizeComposeProjectName(raw string) string {
	s := strings.ToLower(strings.TrimSpace(raw))
	var b strings.Builder
	prevDash := false
	for _, r := range s {
		if (r >= 'a' && r <= 'z') || (r >= '0' && r <= '9') || r == '_' || r == '-' {
			if r == '-' {
				if prevDash {
					continue
				}
				prevDash = true
			} else {
				prevDash = false
			}
			b.WriteRune(r)
		} else if !prevDash {
			b.WriteByte('-')
			prevDash = true
		}
	}
	out := strings.Trim(b.String(), "-_")
	if out == "" {
		return "compose-stack"
	}
	if len(out) > 48 {
		out = strings.TrimRight(out[:48], "-_")
	}
	if out == "" || !composeProjectNameRe.MatchString(out) {
		return "compose-stack"
	}
	return out
}

func resolveImportTarget(rawPath string) (dirPath, composeFile string, err error) {
	rawPath = strings.TrimSpace(rawPath)
	if rawPath == "" {
		return "", "", errors.New("请填写或选择 Compose 编排目录或文件路径")
	}
	if !filepath.IsAbs(rawPath) {
		return "", "", errors.New("请输入绝对路径（例如 /opt/myapp 或 /opt/myapp/docker-compose.yml）")
	}
	clean := filepath.Clean(rawPath)
	st, statErr := os.Stat(clean)
	if statErr != nil {
		if os.IsNotExist(statErr) {
			return "", "", fmt.Errorf("路径不存在: %s", clean)
		}
		return "", "", fmt.Errorf("无法访问路径 %s: %w", clean, statErr)
	}
	if st.IsDir() {
		found := findComposeFileInDir(clean)
		if found == "" {
			return "", "", fmt.Errorf("目录 %s 中未找到 compose.yaml / compose.yml / docker-compose.yml 文件", clean)
		}
		return clean, found, nil
	}
	if !st.Mode().IsRegular() {
		return "", "", fmt.Errorf("路径 %s 不是常规文本文件", clean)
	}
	ext := strings.ToLower(filepath.Ext(clean))
	if ext != ".yml" && ext != ".yaml" {
		return "", "", errors.New("仅支持导入 .yml 或 .yaml 格式的 Compose 编排文件")
	}
	return filepath.Dir(clean), clean, nil
}

func (m *Module) DiscoverExternalCompose(ctx context.Context, scanDir string) []DiscoveredComposeProject {
	managedByName := make(map[string]bool)
	managedByDir := make(map[string]bool)
	if projects, err := m.store.ListComposeProjects(ctx); err == nil {
		for _, p := range projects {
			managedByName[strings.ToLower(strings.TrimSpace(p.Name))] = true
			if strings.TrimSpace(p.DirPath) != "" {
				managedByDir[filepath.Clean(p.DirPath)] = true
			}
		}
	}

	discovered := make([]DiscoveredComposeProject, 0)
	seenDirs := make(map[string]bool)
	seenNames := make(map[string]bool)

	// 1. Auto-discover from Docker container Compose labels (working_dir & config_files)
	if containers, err := m.client.ListContainers(ctx, true); err == nil {
		type containerAgg struct {
			name        string
			workingDir  string
			configFiles string
			running     int
			total       int
			svcSet      map[string]struct{}
		}
		byProj := make(map[string]*containerAgg)
		for _, c := range containers {
			projName := strings.TrimSpace(c.ComposeProject)
			if projName == "" {
				continue
			}
			agg, ok := byProj[projName]
			if !ok {
				agg = &containerAgg{
					name:   projName,
					svcSet: make(map[string]struct{}),
				}
				byProj[projName] = agg
			}
			agg.total++
			if c.State == "running" {
				agg.running++
			}
			if agg.workingDir == "" && strings.TrimSpace(c.ComposeWorkingDir) != "" {
				agg.workingDir = filepath.Clean(strings.TrimSpace(c.ComposeWorkingDir))
			}
			if agg.configFiles == "" && strings.TrimSpace(c.ComposeConfigFiles) != "" {
				agg.configFiles = strings.TrimSpace(c.ComposeConfigFiles)
			}
			if svc := strings.TrimSpace(c.ComposeService); svc != "" {
				agg.svcSet[svc] = struct{}{}
			}
		}

		for _, agg := range byProj {
			normName := strings.ToLower(agg.name)
			if managedByName[normName] {
				continue
			}
			var composeFile string
			if agg.configFiles != "" {
				for _, part := range strings.Split(agg.configFiles, ",") {
					p := strings.TrimSpace(part)
					if p == "" {
						continue
					}
					if !filepath.IsAbs(p) && agg.workingDir != "" {
						p = filepath.Join(agg.workingDir, p)
					}
					p = filepath.Clean(p)
					if st, err := os.Stat(p); err == nil && !st.IsDir() {
						composeFile = p
						break
					}
				}
			}
			dirPath := agg.workingDir
			if dirPath == "" && composeFile != "" {
				dirPath = filepath.Dir(composeFile)
			}
			if composeFile == "" && dirPath != "" {
				composeFile = findComposeFileInDir(dirPath)
			}
			if dirPath != "" && managedByDir[filepath.Clean(dirPath)] {
				continue
			}

			fileReadable := false
			hasEnv := false
			if composeFile != "" {
				if raw, err := readFileLimited(composeFile, maxComposeFileBytes); err == nil {
					fileReadable = true
					for _, s := range ExtractComposeServiceNames(raw) {
						agg.svcSet[s] = struct{}{}
					}
				}
			}
			if dirPath != "" {
				if st, err := os.Stat(filepath.Join(dirPath, ".env")); err == nil && !st.IsDir() {
					hasEnv = true
				}
			}

			svcs := make([]string, 0, len(agg.svcSet))
			for s := range agg.svcSet {
				svcs = append(svcs, s)
			}
			sort.Strings(svcs)

			if dirPath != "" {
				seenDirs[filepath.Clean(dirPath)] = true
			}
			seenNames[normName] = true
			discovered = append(discovered, DiscoveredComposeProject{
				Name:         sanitizeComposeProjectName(agg.name),
				DirPath:      dirPath,
				ComposeFile:  composeFile,
				Services:     svcs,
				RunningCount: agg.running,
				TotalCount:   agg.total,
				FileReadable: fileReadable,
				HasEnv:       hasEnv,
				Source:       "container",
			})
		}
	}

	// 2. Shallow filesystem scan for stopped / not-yet-started Compose directories
	var roots []string
	maxDepth := 2
	if trimmed := strings.TrimSpace(scanDir); trimmed != "" && filepath.IsAbs(trimmed) {
		roots = []string{filepath.Clean(trimmed)}
		maxDepth = 3
	} else if len(m.opts.ScanDirs) > 0 {
		roots = m.opts.ScanDirs
	} else {
		roots = []string{"/opt", "/srv", "/data"}
	}

	panelBase := filepath.Clean(m.composeBaseDir())
	visited := 0
	const maxVisitedDirs = 300

	var walk func(dir string, depth int)
	walk = func(dir string, depth int) {
		if visited >= maxVisitedDirs || depth > maxDepth {
			return
		}
		cleanDir := filepath.Clean(dir)
		if cleanDir == panelBase || cleanDir == "/opt/zeropanel" || strings.HasPrefix(cleanDir, panelBase+string(os.PathSeparator)) {
			return
		}
		visited++

		if !managedByDir[cleanDir] && !seenDirs[cleanDir] {
			if cf := findComposeFileInDir(cleanDir); cf != "" {
				if raw, err := readFileLimited(cf, maxComposeFileBytes); err == nil {
					if svcs := ExtractComposeServiceNames(raw); len(svcs) > 0 {
						seenDirs[cleanDir] = true
						hasEnv := false
						if st, err := os.Stat(filepath.Join(cleanDir, ".env")); err == nil && !st.IsDir() {
							hasEnv = true
						}
						candName := sanitizeComposeProjectName(filepath.Base(cleanDir))
						if managedByName[candName] || seenNames[candName] {
							parent := sanitizeComposeProjectName(filepath.Base(filepath.Dir(cleanDir)))
							alt := sanitizeComposeProjectName(parent + "-" + candName)
							if !managedByName[alt] && !seenNames[alt] {
								candName = alt
							}
						}
						seenNames[candName] = true
						discovered = append(discovered, DiscoveredComposeProject{
							Name:         candName,
							DirPath:      cleanDir,
							ComposeFile:  cf,
							Services:     svcs,
							FileReadable: true,
							HasEnv:       hasEnv,
							Source:       "filesystem",
						})
						return // Don't recurse deeper inside an already-identified stack directory
					}
				}
			}
		}

		if depth == maxDepth {
			return
		}
		entries, err := os.ReadDir(cleanDir)
		if err != nil {
			return
		}
		for _, ent := range entries {
			if visited >= maxVisitedDirs {
				return
			}
			if !ent.IsDir() || ent.Type()&os.ModeSymlink != 0 {
				continue
			}
			name := ent.Name()
			if strings.HasPrefix(name, ".") || name == "node_modules" || name == "vendor" || name == "venv" || name == "__pycache__" {
				continue
			}
			walk(filepath.Join(cleanDir, name), depth+1)
		}
	}

	for _, root := range roots {
		if st, err := os.Stat(root); err == nil && st.IsDir() {
			walk(root, 0)
		}
	}

	sort.Slice(discovered, func(i, j int) bool {
		if discovered[i].Source != discovered[j].Source {
			return discovered[i].Source == "container"
		}
		if discovered[i].RunningCount != discovered[j].RunningCount {
			return discovered[i].RunningCount > discovered[j].RunningCount
		}
		return discovered[i].Name < discovered[j].Name
	})
	return discovered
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
	ymlPath := resolveComposeFilePath(proj)
	proj.ComposeFile = ymlPath
	if err := os.WriteFile(ymlPath, []byte(proj.ComposeYML), 0o640); err != nil {
		return err
	}
	envPath := filepath.Join(proj.DirPath, ".env")
	if strings.TrimSpace(proj.EnvContent) != "" {
		if err := os.WriteFile(envPath, []byte(proj.EnvContent), 0o600); err != nil {
			return err
		}
	} else if !m.isExternalComposeProject(proj) {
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
	ymlFile := resolveComposeFilePath(proj)
	if _, statErr := os.Stat(ymlFile); os.IsNotExist(statErr) {
		if err := m.writeComposeFiles(proj); err != nil {
			return fmt.Errorf("写入 Compose 编排文件失败: %w", err)
		}
		ymlFile = resolveComposeFilePath(proj)
	}
	if m.opts.ComposeActionFunc != nil {
		return m.opts.ComposeActionFunc(ctx, proj, action, logOut)
	}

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
