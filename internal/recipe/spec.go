package recipe

import (
	"bytes"
	"embed"
	"errors"
	"fmt"
	"io/fs"
	"os"
	"path/filepath"
	"regexp"
	"slices"
	"sort"
	"strconv"
	"strings"
	"text/template"

	"gopkg.in/yaml.v3"

	"github.com/NotPeppa/ZeroPanel/internal/security"
	"github.com/NotPeppa/ZeroPanel/internal/system"
)

//go:embed builtin/*.yaml builtin/templates/*.tmpl
var builtinFS embed.FS

var (
	recipeIDRe   = regexp.MustCompile(`^[a-z0-9][a-z0-9_-]{1,31}$`)
	randomGenRe  = regexp.MustCompile(`^random\((\d+)\)$`)
	ErrNotFound  = errors.New("应用配方不存在")
)

type ParamOption struct {
	Value string `yaml:"value" json:"value"`
	Label string `yaml:"label" json:"label"`
}

type ParamSpec struct {
	Key         string        `yaml:"key" json:"key"`
	Label       string        `yaml:"label" json:"label"`
	Default     string        `yaml:"default" json:"default"`
	Options     []ParamOption `yaml:"options,omitempty" json:"options,omitempty"`
	Immutable   bool          `yaml:"immutable,omitempty" json:"immutable,omitempty"`
	Generate    string        `yaml:"generate,omitempty" json:"generate,omitempty"`
	Secret      bool          `yaml:"secret,omitempty" json:"secret,omitempty"`
	Description string        `yaml:"description,omitempty" json:"description,omitempty"`
}

type MatchCondition struct {
	Distro  string            `yaml:"distro,omitempty" json:"distro,omitempty"`
	Family  string            `yaml:"family,omitempty" json:"family,omitempty"`
	Version string            `yaml:"version,omitempty" json:"version,omitempty"`
	Arch    string            `yaml:"arch,omitempty" json:"arch,omitempty"`
	Params  map[string]string `yaml:"params,omitempty" json:"params,omitempty"`
}

type SourceSpec struct {
	When       MatchCondition `yaml:"when" json:"when"`
	Type       string         `yaml:"type" json:"type"` // "pkg" | "binary"
	Repos      []string       `yaml:"repos,omitempty" json:"repos,omitempty"`
	Packages   []string       `yaml:"packages,omitempty" json:"packages,omitempty"`
	BinaryURL  string         `yaml:"binary_url,omitempty" json:"binary_url,omitempty"`
	SHA256     string         `yaml:"sha256,omitempty" json:"sha256,omitempty"`
	BinaryArgs []string       `yaml:"binary_args,omitempty" json:"binary_args,omitempty"`
	Service    string         `yaml:"service" json:"service"`
	ConfigPath string         `yaml:"config_path" json:"config_path"`
	DataDir    string         `yaml:"data_dir,omitempty" json:"data_dir,omitempty"`
	InitCmd    []string       `yaml:"init_cmd,omitempty" json:"init_cmd,omitempty"`
}

type ConfigSpec struct {
	Template string `yaml:"template,omitempty" json:"template,omitempty"`
	Inline   string `yaml:"inline,omitempty" json:"inline,omitempty"`
	Mode     string `yaml:"mode,omitempty" json:"mode,omitempty"`
}

type SELinuxPortSpec struct {
	Port  string `yaml:"port" json:"port"`
	Proto string `yaml:"proto,omitempty" json:"proto,omitempty"`
	Type  string `yaml:"type" json:"type"`
}

type SELinuxSpec struct {
	Ports []SELinuxPortSpec `yaml:"ports,omitempty" json:"ports,omitempty"`
}

type HealthSpec struct {
	TCP     string `yaml:"tcp,omitempty" json:"tcp,omitempty"`
	Timeout string `yaml:"timeout,omitempty" json:"timeout,omitempty"`
}

type UninstallSpec struct {
	KeepDataByDefault bool `yaml:"keep_data_by_default" json:"keep_data_by_default"`
}

type Recipe struct {
	ID                string        `yaml:"id" json:"id"`
	Name              string        `yaml:"name" json:"name"`
	Version           string        `yaml:"version" json:"version"`
	Category          string        `yaml:"category" json:"category"`
	Description       string        `yaml:"description" json:"description"`
	UnsupportedNotice string        `yaml:"unsupported_notice,omitempty" json:"-"`
	Params            []ParamSpec   `yaml:"params" json:"params"`
	Sources           []SourceSpec  `yaml:"sources" json:"sources"`
	Config            ConfigSpec    `yaml:"config" json:"config"`
	SELinux           SELinuxSpec   `yaml:"selinux" json:"selinux"`
	Health            HealthSpec    `yaml:"health" json:"health"`
	Uninstall         UninstallSpec `yaml:"uninstall" json:"uninstall"`
}

// ParseRecipe parses and validates a YAML recipe definition (§14).
func ParseRecipe(raw []byte) (*Recipe, error) {
	var r Recipe
	// Set default uninstall.keep_data_by_default = true unless overridden
	r.Uninstall.KeepDataByDefault = true
	if err := yaml.Unmarshal(raw, &r); err != nil {
		return nil, fmt.Errorf("解析 YAML 配方失败: %w", err)
	}
	r.ID = strings.ToLower(strings.TrimSpace(r.ID))
	if !recipeIDRe.MatchString(r.ID) {
		return nil, fmt.Errorf("非法的配方 ID %q", r.ID)
	}
	if strings.TrimSpace(r.Name) == "" {
		return nil, fmt.Errorf("配方 %s 缺少 name 字段", r.ID)
	}
	if r.Version == "" {
		r.Version = "1.0.0"
	}
	if r.Category == "" {
		r.Category = "service"
	}
	if len(r.Sources) == 0 {
		return nil, fmt.Errorf("配方 %s 至少需要定义一个安装源 (sources)", r.ID)
	}
	for i, s := range r.Sources {
		if s.Type != "pkg" && s.Type != "binary" {
			return nil, fmt.Errorf("配方 %s 第 %d 个源的 type=%q 不受支持（仅支持 pkg 或 binary）", r.ID, i+1, s.Type)
		}
		if s.Type == "pkg" && len(s.Packages) == 0 {
			return nil, fmt.Errorf("配方 %s 第 %d 个 pkg 源缺少 packages", r.ID, i+1)
		}
		if s.Type == "binary" && (strings.TrimSpace(s.BinaryURL) == "" || strings.TrimSpace(s.SHA256) == "") {
			return nil, fmt.Errorf("配方 %s 第 %d 个 binary 源必须同时提供 binary_url 与 sha256", r.ID, i+1)
		}
	}
	return &r, nil
}

// LoadCatalog loads built-in recipes and overlays any external YAML recipes in <dataDir>/recipes (§14).
func LoadCatalog(dataDir string) ([]Recipe, error) {
	byID := make(map[string]Recipe)

	entries, err := fs.ReadDir(builtinFS, "builtin")
	if err != nil {
		return nil, err
	}
	for _, de := range entries {
		if de.IsDir() || (!strings.HasSuffix(de.Name(), ".yaml") && !strings.HasSuffix(de.Name(), ".yml")) {
			continue
		}
		raw, err := builtinFS.ReadFile("builtin/" + de.Name())
		if err != nil {
			return nil, err
		}
		r, err := ParseRecipe(raw)
		if err != nil {
			return nil, err
		}
		byID[r.ID] = *r
	}

	if dataDir != "" {
		extDir := filepath.Join(dataDir, "recipes")
		if extEntries, err := os.ReadDir(extDir); err == nil {
			for _, de := range extEntries {
				if de.IsDir() || (!strings.HasSuffix(de.Name(), ".yaml") && !strings.HasSuffix(de.Name(), ".yml")) {
					continue
				}
				raw, err := os.ReadFile(filepath.Join(extDir, de.Name()))
				if err != nil {
					continue
				}
				if r, err := ParseRecipe(raw); err == nil {
					byID[r.ID] = *r
				}
			}
		}
	}

	out := make([]Recipe, 0, len(byID))
	for _, r := range byID {
		out = append(out, r)
	}
	sort.Slice(out, func(i, j int) bool {
		if out[i].Category != out[j].Category {
			return out[i].Category < out[j].Category
		}
		return out[i].ID < out[j].ID
	})
	return out, nil
}

func GetRecipe(dataDir, id string) (*Recipe, error) {
	list, err := LoadCatalog(dataDir)
	if err != nil {
		return nil, err
	}
	for _, r := range list {
		if r.ID == id {
			cp := r
			return &cp, nil
		}
	}
	return nil, ErrNotFound
}

// DefaultParamMap returns the default parameter map for source matching before user input is submitted.
func (r *Recipe) DefaultParamMap() map[string]string {
	m := make(map[string]string, len(r.Params))
	for _, p := range r.Params {
		if p.Default != "" {
			m[p.Key] = p.Default
		} else if len(p.Options) > 0 {
			m[p.Key] = p.Options[0].Value
		}
	}
	return m
}

// MatchSource evaluates `sources` top-to-bottom against the host OSInfo using default parameters (§14).
// Under `distro_only` policy, if the default `db_version` uses an external repository, it falls back to checking `db_version=distro` so L1-compatible options remain installable.
func (r *Recipe) MatchSource(info system.OSInfo, repoPolicy string) (*SourceSpec, string) {
	src, reason := r.MatchSourceWithParams(info, repoPolicy, r.DefaultParamMap())
	if src == nil && repoPolicy == "distro_only" {
		for _, p := range r.Params {
			if p.Key == "db_version" {
				for _, opt := range p.Options {
					if opt.Value == "distro" {
						if altSrc, altReason := r.MatchSourceWithParams(info, repoPolicy, map[string]string{"db_version": "distro"}); altSrc != nil {
							return altSrc, altReason
						}
					}
				}
			}
		}
	}
	return src, reason
}

// MatchSourceWithParams evaluates `sources` top-to-bottom against both host OSInfo and chosen parameters (e.g. `db_version`).
func (r *Recipe) MatchSourceWithParams(info system.OSInfo, repoPolicy string, params map[string]string) (*SourceSpec, string) {
	effParams := r.DefaultParamMap()
	for k, v := range params {
		if strings.TrimSpace(v) != "" {
			effParams[k] = strings.TrimSpace(v)
		}
	}

	// In local macOS dev/test mode ("darwin"), pick the first source matching `cond.Params` so version selection & repo policy still work in tests
	if info.Family == "darwin" || info.OS == "darwin" {
		var blockedDarwin bool
		for _, src := range r.Sources {
			if !matchesParamCondition(src.When.Params, effParams) {
				continue
			}
			if repoPolicy == "distro_only" && len(src.Repos) > 0 {
				blockedDarwin = true
				continue
			}
			cp := src
			return &cp, ""
		}
		if blockedDarwin {
			return nil, "当前已开启「仅使用发行版软件源 (distro_only)」，所选版本依赖外部仓库（可改选「系统自带默认版本」）"
		}
		cp := r.Sources[0]
		return &cp, ""
	}

	var blockedByPolicy bool
	for _, src := range r.Sources {
		if !matchesCondition(src.When, info) || !matchesParamCondition(src.When.Params, effParams) {
			continue
		}
		if repoPolicy == "distro_only" && len(src.Repos) > 0 {
			blockedByPolicy = true
			continue
		}
		cp := src
		return &cp, ""
	}

	if blockedByPolicy {
		return nil, "当前已开启「仅使用发行版软件源 (distro_only)」，所选版本依赖外部软件仓库（可改选「系统自带默认版本」）"
	}
	if r.UnsupportedNotice != "" {
		return nil, r.UnsupportedNotice
	}
	return nil, fmt.Sprintf("当前系统 (%s %s / %s) 没有匹配所选版本的安装源", info.Distro, info.Version, info.Arch)
}

func matchesParamCondition(condParams map[string]string, actual map[string]string) bool {
	for k, expr := range condParams {
		expr = strings.TrimSpace(expr)
		if expr == "" {
			continue
		}
		got := strings.TrimSpace(actual[k])
		if strings.HasPrefix(expr, "!=") {
			forbidden := splitTrimLower(strings.TrimPrefix(expr, "!="))
			if slices.Contains(forbidden, strings.ToLower(got)) {
				return false
			}
			continue
		}
		allowed := splitTrimLower(expr)
		if !slices.Contains(allowed, strings.ToLower(got)) {
			return false
		}
	}
	return true
}

// RenderSourceSpec interpolates template placeholders (such as `{{.db_version}}`) in Packages, Service, ConfigPath, DataDir, and InitCmd.
func RenderSourceSpec(src *SourceSpec, vars map[string]string) (*SourceSpec, error) {
	if src == nil {
		return nil, nil
	}
	extVars := make(map[string]string, len(vars)+2)
	for k, v := range vars {
		extVars[k] = v
	}
	if dbv, ok := vars["db_version"]; ok {
		extVars["db_version_nodot"] = strings.ReplaceAll(dbv, ".", "")
	}

	cp := *src
	if len(src.Packages) > 0 {
		cp.Packages = make([]string, 0, len(src.Packages))
		for _, p := range src.Packages {
			v, err := RenderTemplateString(p, extVars)
			if err != nil {
				return nil, err
			}
			if v != "" {
				cp.Packages = append(cp.Packages, v)
			}
		}
	}
	if len(src.InitCmd) > 0 {
		cp.InitCmd = make([]string, 0, len(src.InitCmd))
		for _, a := range src.InitCmd {
			v, err := RenderTemplateString(a, extVars)
			if err != nil {
				return nil, err
			}
			cp.InitCmd = append(cp.InitCmd, v)
		}
	}
	var err error
	if cp.Service, err = RenderTemplateString(src.Service, extVars); err != nil {
		return nil, err
	}
	if cp.ConfigPath, err = RenderTemplateString(src.ConfigPath, extVars); err != nil {
		return nil, err
	}
	if cp.DataDir, err = RenderTemplateString(src.DataDir, extVars); err != nil {
		return nil, err
	}
	return &cp, nil
}

func matchesCondition(cond MatchCondition, info system.OSInfo) bool {
	if cond.Distro != "" {
		distros := splitTrimLower(cond.Distro)
		if !slices.Contains(distros, strings.ToLower(info.Distro)) {
			return false
		}
	}
	if cond.Family != "" {
		families := splitTrimLower(cond.Family)
		if !slices.Contains(families, strings.ToLower(info.Family)) {
			return false
		}
	}
	if cond.Arch != "" {
		archs := splitTrimLower(cond.Arch)
		if !slices.Contains(archs, strings.ToLower(info.Arch)) {
			return false
		}
	}
	if cond.Version != "" && !matchesVersionConstraint(cond.Version, info.MajorVersion, info.Version) {
		return false
	}
	return true
}

func matchesVersionConstraint(expr string, major int, fullVer string) bool {
	expr = strings.TrimSpace(expr)
	if expr == "" {
		return true
	}
	cur := major
	if cur == 0 && fullVer != "" {
		cur, _ = strconv.Atoi(strings.Split(fullVer, ".")[0])
	}

	var op, numStr string
	for _, prefix := range []string{">=", "<=", "==", "!=", ">", "<", "="} {
		if strings.HasPrefix(expr, prefix) {
			op = prefix
			numStr = strings.TrimSpace(strings.TrimPrefix(expr, prefix))
			break
		}
	}
	if op == "" {
		op = "="
		numStr = expr
	}
	target, err := strconv.Atoi(strings.Split(numStr, ".")[0])
	if err != nil {
		return false
	}
	switch op {
	case ">=":
		return cur >= target
	case "<=":
		return cur <= target
	case ">":
		return cur > target
	case "<":
		return cur < target
	case "!=":
		return cur != target
	default:
		return cur == target
	}
}

// ResolveParams merges user inputs with recipe defaults and `generate: random(N)`, separating public vs secret maps.
func (r *Recipe) ResolveParams(input map[string]string, existingSecrets map[string]string) (pub map[string]string, sec map[string]string, merged map[string]string, err error) {
	pub = make(map[string]string)
	sec = make(map[string]string)
	merged = make(map[string]string)

	for _, p := range r.Params {
		val := ""
		if input != nil {
			val = strings.TrimSpace(input[p.Key])
		}
		if val == "" && p.Secret && existingSecrets != nil {
			val = existingSecrets[p.Key]
		}
		if val == "" && p.Default != "" {
			val = p.Default
		}
		if val == "" && p.Generate != "" {
			if m := randomGenRe.FindStringSubmatch(strings.TrimSpace(p.Generate)); len(m) == 2 {
				n, _ := strconv.Atoi(m[1])
				if n < 8 {
					n = 16
				}
				gen, gErr := security.GeneratePassword(n)
				if gErr != nil {
					return nil, nil, nil, gErr
				}
				val = gen
			}
		}
		if len(p.Options) > 0 {
			validOpt := false
			for _, opt := range p.Options {
				if opt.Value == val {
					validOpt = true
					break
				}
			}
			if !validOpt {
				return nil, nil, nil, fmt.Errorf("参数 %q 的取值 %q 不在允许的选项列表中", p.Key, val)
			}
		}
		if strings.ContainsAny(val, "\r\n\x00") {
			return nil, nil, nil, fmt.Errorf("参数 %q 包含非法换行或控制字符", p.Key)
		}
		if p.Key == "port" && val != "" {
			portNum, pErr := strconv.Atoi(val)
			if pErr != nil || portNum < 1 || portNum > 65535 {
				return nil, nil, nil, fmt.Errorf("端口号 %q 必须在 1–65535 之间", val)
			}
		}
		merged[p.Key] = val
		if p.Secret {
			sec[p.Key] = val
		} else {
			pub[p.Key] = val
		}
	}
	return pub, sec, merged, nil
}

// RenderConfig renders either an external/builtin `.tmpl` file or `config.inline` with Go `text/template`.
func (r *Recipe) RenderConfig(dataDir string, vars map[string]string) (string, error) {
	var tmplText string
	if r.Config.Inline != "" {
		tmplText = r.Config.Inline
	} else if r.Config.Template != "" {
		cleanName := filepath.Base(r.Config.Template)
		if dataDir != "" {
			extPath := filepath.Join(dataDir, "recipes", "templates", cleanName)
			if raw, err := os.ReadFile(extPath); err == nil {
				tmplText = string(raw)
			}
		}
		if tmplText == "" {
			raw, err := builtinFS.ReadFile("builtin/templates/" + cleanName)
			if err != nil {
				return "", fmt.Errorf("未找到配置模板 %s: %w", cleanName, err)
			}
			tmplText = string(raw)
		}
	} else {
		return "", nil
	}

	tpl, err := template.New(r.ID).Option("missingkey=error").Parse(tmplText)
	if err != nil {
		return "", fmt.Errorf("解析配置模板失败: %w", err)
	}
	var buf bytes.Buffer
	if err := tpl.Execute(&buf, vars); err != nil {
		return "", fmt.Errorf("渲染配置模板失败: %w", err)
	}
	return buf.String(), nil
}

func RenderTemplateString(expr string, vars map[string]string) (string, error) {
	if !strings.Contains(expr, "{{") {
		return expr, nil
	}
	tpl, err := template.New("inline").Option("missingkey=error").Parse(expr)
	if err != nil {
		return "", err
	}
	var buf bytes.Buffer
	if err := tpl.Execute(&buf, vars); err != nil {
		return "", err
	}
	return strings.TrimSpace(buf.String()), nil
}

func splitTrimLower(s string) []string {
	var out []string
	for _, p := range strings.Split(s, ",") {
		t := strings.ToLower(strings.TrimSpace(p))
		if t != "" {
			out = append(out, t)
		}
	}
	return out
}
