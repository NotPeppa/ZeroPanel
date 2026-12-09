package caddy

import (
	"archive/tar"
	"bytes"
	"compress/gzip"
	"context"
	"crypto/sha512"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/url"
	"os"
	osexec "os/exec"
	osuser "os/user"
	"path/filepath"
	"regexp"
	"slices"
	"strings"
	"time"

	"github.com/NotPeppa/ZeroPanel/internal/store"
	"github.com/NotPeppa/ZeroPanel/internal/system"
	sysExec "github.com/NotPeppa/ZeroPanel/internal/system/exec"
	"github.com/NotPeppa/ZeroPanel/internal/system/svc"
	"github.com/NotPeppa/ZeroPanel/internal/webserver"
)

var caddySemverRe = regexp.MustCompile(`^\d+\.\d+\.\d+$`)

var BuiltinCaddyReleases = []string{"2.9.1", "2.8.4", "2.7.6"}

type Engine struct {
	plat       system.Platform
	runner     *sysExec.Runner
	configFile string // /etc/caddy/zeropanel.json in production, or <data_dir>/webserver/caddy/zeropanel.json in dev
	adminSock  string // /run/caddy/admin.sock
	dataDir    string
	runDir     string
}

func New(plat system.Platform, runner *sysExec.Runner, dataDir, runDir string) *Engine {
	cfgFile := "/etc/caddy/zeropanel.json"
	adminSock := "/run/caddy/admin.sock"
	if os.Geteuid() != 0 {
		cfgFile = filepath.Join(dataDir, "webserver", "caddy", "zeropanel.json")
		adminSock = filepath.Join(runDir, "caddy-admin.sock")
	}
	if dataDir == "" {
		dataDir = "/var/lib/zeropanel"
	}
	if runDir == "" {
		runDir = "/run/zeropanel"
	}
	return &Engine{
		plat:       plat,
		runner:     runner,
		configFile: cfgFile,
		adminSock:  adminSock,
		dataDir:    dataDir,
		runDir:     runDir,
	}
}

func (e *Engine) ID() string   { return "caddy" }
func (e *Engine) Name() string { return "Caddy" }

func lookCaddyBin() (string, bool) {
	if p, err := osexec.LookPath("caddy"); err == nil && p != "" {
		return p, true
	}
	for _, cand := range []string{"/usr/local/bin/caddy", "/usr/bin/caddy", "/usr/sbin/caddy"} {
		if st, err := os.Stat(cand); err == nil && !st.IsDir() {
			return cand, true
		}
	}
	return "", false
}

func (e *Engine) Detect() (webserver.EngineStatus, error) {
	st := webserver.EngineStatus{
		ID:   "caddy",
		Name: "Caddy",
	}
	bin, ok := lookCaddyBin()
	if !ok {
		return st, nil
	}
	st.Installed = true
	if res, err := e.runner.Run(context.Background(), 5*time.Second, bin, "version"); err == nil && res != nil {
		fields := strings.Fields(res.Stdout)
		if len(fields) > 0 {
			st.Version = strings.TrimPrefix(fields[0], "v")
		}
	}
	if svcSt, err := e.plat.Service().Status("caddy"); err == nil {
		st.Running = svcSt.Running
	}
	return st, nil
}

func (e *Engine) Install(ctx context.Context, out io.Writer) error {
	return e.InstallVersion(ctx, "", out)
}

func (e *Engine) VersionOptions(repoPolicy string) []webserver.VersionOption {
	distroOnly := repoPolicy == "distro_only"
	binReason := ""
	if distroOnly {
		binReason = "当前已开启仅使用发行版自带源 (distro_only) 策略"
	}

	opts := make([]webserver.VersionOption, 0, len(BuiltinCaddyReleases)+1)
	for idx, ver := range BuiltinCaddyReleases {
		tagNote := "稳定兼容版"
		if idx == 0 {
			tagNote = "最新推荐稳定版"
		}
		opts = append(opts, webserver.VersionOption{
			Value:       ver,
			Label:       fmt.Sprintf("Caddy v%s (%s · 官方预编译直装)", ver, tagNote),
			Description: "下载 GitHub 官方预编译单二进制并强制校验 checksums.txt SHA-512，自动注册系统守护服务（不受系统源缺失限制）",
			Source:      "github-release",
			Recommended: !distroOnly && idx == 0,
			Supported:   !distroOnly,
			Reason:      binReason,
		})
	}
	opts = append(opts, webserver.VersionOption{
		Value:       "distro",
		Label:       "系统发行版默认软件源版 (apt / dnf / apk · L1 原生源)",
		Description: "通过当前系统包管理器安装发行版仓库自带的 Caddy 包（部分精简 RHEL 源可能未收录）",
		Source:      "distro",
		Recommended: distroOnly,
		Supported:   true,
	})
	return opts
}

// FetchUpstreamReleases queries GitHub Releases for newer official Caddy versions, falling back gracefully to BuiltinCaddyReleases.
func FetchUpstreamReleases(ctx context.Context, cli *http.Client) ([]string, bool) {
	if cli == nil {
		cli = &http.Client{Timeout: 3500 * time.Millisecond}
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, "https://api.github.com/repos/caddyserver/caddy/releases?per_page=10", nil)
	if err != nil {
		return append([]string{}, BuiltinCaddyReleases...), false
	}
	req.Header.Set("Accept", "application/vnd.github+json")
	req.Header.Set("User-Agent", "ZeroPanel")
	resp, err := cli.Do(req)
	if err != nil || resp.StatusCode != http.StatusOK {
		if resp != nil {
			_ = resp.Body.Close()
		}
		return append([]string{}, BuiltinCaddyReleases...), false
	}
	defer resp.Body.Close()

	var items []struct {
		TagName    string `json:"tag_name"`
		Draft      bool   `json:"draft"`
		Prerelease bool   `json:"prerelease"`
	}
	raw, err := io.ReadAll(io.LimitReader(resp.Body, 512*1024))
	if err != nil || json.Unmarshal(raw, &items) != nil {
		return append([]string{}, BuiltinCaddyReleases...), false
	}

	seen := make(map[string]bool)
	var out []string
	for _, it := range items {
		if it.Draft || it.Prerelease {
			continue
		}
		ver := strings.TrimPrefix(strings.TrimSpace(it.TagName), "v")
		if caddySemverRe.MatchString(ver) && !seen[ver] {
			seen[ver] = true
			out = append(out, ver)
		}
	}
	for _, b := range BuiltinCaddyReleases {
		if !seen[b] {
			seen[b] = true
			out = append(out, b)
		}
	}
	return out, len(out) > 0
}

func (e *Engine) InstallVersion(ctx context.Context, version string, out io.Writer) error {
	return e.InstallVersionWithClient(ctx, version, nil, out)
}

func (e *Engine) InstallVersionWithClient(ctx context.Context, version string, httpClient *http.Client, out io.Writer) error {
	if out == nil {
		out = io.Discard
	}
	ver := strings.TrimPrefix(strings.ToLower(strings.TrimSpace(version)), "v")
	if ver == "" {
		if e.plat.Info().Family == "alpine" {
			ver = "distro"
		} else {
			ver = BuiltinCaddyReleases[0]
		}
	}

	if ver == "distro" {
		if err := e.plat.Pkg().Install(ctx, []string{"caddy"}, out); err != nil {
			return err
		}
	} else if caddySemverRe.MatchString(ver) {
		if os.Geteuid() == 0 {
			if err := e.installOfficialReleaseBinary(ctx, ver, httpClient, out); err != nil {
				return err
			}
		} else {
			fmt.Fprintf(out, "[dev-mode] 模拟下载、SHA-512 校验并安装 Caddy v%s 官方预编译包...\n", ver)
		}
	} else {
		return fmt.Errorf("不支持的 Caddy 版本格式 %q（示例: 2.9.1 或 distro）", version)
	}

	if os.Geteuid() == 0 {
		_ = e.plat.Firewall().AllowPort(80, "tcp")
		_ = e.plat.Firewall().AllowPort(443, "tcp+udp")
		if e.plat.MAC().Enforcing() {
			_ = e.plat.MAC().SetBoolean("httpd_can_network_connect", true)
		}
		changed, err := e.ensureManagedServiceOverride(ctx)
		if err != nil {
			return err
		}
		service := e.plat.Service()
		_ = service.Enable("caddy")
		if state, _ := service.Status("caddy"); state.Running && (changed || ver != "distro") {
			return service.Restart("caddy")
		}
		_ = service.Start("caddy")
	}
	return nil
}

func (e *Engine) EnsureServiceAccount() error {
	_, _, err := e.resolveCaddyUser()
	return err
}

func (e *Engine) resolveCaddyUser() (uid, gid int, err error) {
	if os.Geteuid() != 0 {
		return -1, -1, nil
	}
	u, err := e.plat.Users().EnsureSystemUser("caddy")
	if err != nil {
		return -1, -1, fmt.Errorf("无法创建 Caddy 服务账户: %w", err)
	}
	group, err := osuser.LookupGroup("caddy")
	if err != nil {
		return -1, -1, fmt.Errorf("无法找到 Caddy 服务组: %w", err)
	}
	if u == nil || u.UID <= 0 || u.GID <= 0 || group.Gid != fmt.Sprint(u.GID) {
		return -1, -1, fmt.Errorf("Caddy 服务必须使用专用的非 root caddy 账户和组")
	}
	return u.UID, u.GID, nil
}

// syncCaddyRuntimePermissions ensures non-root Caddy can read its config, existing TLS private keys,
// ACME webroot, writable state dir (/var/lib/caddy), and traverse runDir for PHP-FPM sockets.
func (e *Engine) syncCaddyRuntimePermissions(caddyUID, caddyGID int) {
	if os.Geteuid() != 0 || caddyGID <= 0 {
		return
	}
	_ = os.Chown(filepath.Dir(e.configFile), 0, caddyGID)
	_ = os.Chmod(filepath.Dir(e.configFile), 0o750)
	if _, err := os.Stat(e.configFile); err == nil {
		_ = os.Chown(e.configFile, 0, caddyGID)
		_ = os.Chmod(e.configFile, 0o640)
	}
	if caddyUID > 0 {
		_ = os.Chown(filepath.Dir(e.adminSock), caddyUID, caddyGID)
		_ = os.Chmod(filepath.Dir(e.adminSock), 0o750)
		// Caddy creates its XDG subdirectories inside this writable state directory.
		const stateDir = "/var/lib/caddy"
		if os.MkdirAll(stateDir, 0o750) == nil {
			_ = os.Chown(stateDir, caddyUID, caddyGID)
			_ = os.Chmod(stateDir, 0o750)
		}
	}
	// Migrate pre-existing site TLS cert private keys under <dataDir>/certs from root:root 0600 -> root:caddy 0640
	if e.dataDir != "" {
		certsDir := filepath.Join(e.dataDir, "certs")
		if st, err := os.Stat(certsDir); err == nil && st.IsDir() {
			_ = os.Chown(certsDir, 0, caddyGID)
			_ = os.Chmod(certsDir, 0o750)
			if entries, err := os.ReadDir(certsDir); err == nil {
				for _, ent := range entries {
					if !ent.IsDir() {
						continue
					}
					sub := filepath.Join(certsDir, ent.Name())
					_ = os.Chown(sub, 0, caddyGID)
					_ = os.Chmod(sub, 0o750)
					keyPath := filepath.Join(sub, "privkey.pem")
					if kst, kErr := os.Lstat(keyPath); kErr == nil && kst.Mode().IsRegular() {
						_ = os.Chown(keyPath, 0, caddyGID)
						_ = os.Chmod(keyPath, 0o640)
					}
				}
			}
		}
		acmeDir := filepath.Join(e.dataDir, "acme-webroot")
		if st, err := os.Stat(acmeDir); err == nil && st.IsDir() {
			_ = os.Chmod(acmeDir, 0o755)
		}
	}
	// Allow caddy to traverse /run/zeropanel (0751, non-listable) to reach /run/zeropanel/php/site-*.sock
	if e.runDir != "" {
		if st, err := os.Stat(e.runDir); err == nil && st.IsDir() {
			_ = os.Chmod(e.runDir, 0o751)
		}
	}
}

// MigrateService reconciles the unit of an already active Caddy installation.
func (e *Engine) MigrateService(ctx context.Context) error {
	changed, err := e.ensureManagedServiceOverride(ctx)
	if err != nil || !changed {
		return err
	}
	if status, _ := e.plat.Service().Status("caddy"); status.Running {
		return e.plat.Service().Restart("caddy")
	}
	return nil
}

func (e *Engine) ensureManagedServiceOverride(ctx context.Context) (bool, error) {
	if os.Geteuid() != 0 {
		return false, nil
	}
	bin, ok := lookCaddyBin()
	if !ok {
		return false, fmt.Errorf("找不到 Caddy 可执行文件")
	}
	caddyUID, caddyGID, err := e.resolveCaddyUser()
	if err != nil {
		return false, err
	}
	for _, dir := range []string{filepath.Dir(e.configFile), filepath.Dir(e.adminSock)} {
		if err := os.MkdirAll(dir, 0o750); err != nil {
			return false, err
		}
	}
	if _, err := os.Stat(e.configFile); os.IsNotExist(err) {
		initJSON := fmt.Sprintf("{\"admin\":{\"listen\":\"unix/%s\"}}\n", e.adminSock)
		if err := os.WriteFile(e.configFile, []byte(initJSON), 0o640); err != nil {
			return false, err
		}
	} else if err != nil {
		return false, err
	}
	e.syncCaddyRuntimePermissions(caddyUID, caddyGID)

	groups := make([]string, 0, 2)
	for _, name := range []string{"www-data", "nginx"} {
		group, err := osuser.LookupGroup(name)
		if err == nil && group.Gid != "0" && group.Gid != fmt.Sprint(caddyGID) {
			groups = append(groups, name)
		}
	}

	switch e.plat.Service().Name() {
	case "openrc":
		return e.ensureOpenRCService(ctx, bin, groups)
	case "systemd":
		dropDir := "/etc/systemd/system/caddy.service.d"
		if err := os.MkdirAll(dropDir, 0o755); err != nil {
			return false, err
		}
		extraGroups := ""
		if len(groups) != 0 {
			extraGroups = "SupplementaryGroups=" + strings.Join(groups, " ") + "\n"
		}
		dropContent := fmt.Sprintf(`[Service]
RuntimeDirectory=caddy
RuntimeDirectoryMode=0750
StateDirectory=caddy
StateDirectoryMode=0750
Environment=HOME=/var/lib/caddy
Environment=XDG_DATA_HOME=/var/lib/caddy
Environment=XDG_CONFIG_HOME=/var/lib/caddy/config
User=caddy
Group=caddy
%sAmbientCapabilities=CAP_NET_BIND_SERVICE
CapabilityBoundingSet=CAP_NET_BIND_SERVICE
NoNewPrivileges=true
ExecStart=
ExecStart=%s run --environ --config %s
ExecReload=
ExecReload=%s reload --config %s --force
`, extraGroups, bin, e.configFile, bin, e.configFile)
		path := filepath.Join(dropDir, "zeropanel.conf")
		previous, existed := readFileOptional(path)
		if bytes.Equal(previous, []byte(dropContent)) {
			return false, nil
		}
		if err := writeServiceFile(path, []byte(dropContent)); err != nil {
			return false, err
		}
		_, err := e.runner.Run(ctx, 10*time.Second, "systemctl", "daemon-reload")
		if err != nil {
			if existed {
				_ = writeServiceFile(path, previous)
			} else {
				_ = os.Remove(path)
			}
			return false, err
		}
		return true, nil
	default:
		return false, fmt.Errorf("当前服务管理器不支持配置 Caddy 降权运行")
	}
}

func writeServiceFile(path string, content []byte) error {
	file, err := os.CreateTemp(filepath.Dir(path), ".zp-caddy-*")
	if err != nil {
		return err
	}
	defer os.Remove(file.Name())
	if _, err := file.Write(content); err != nil {
		_ = file.Close()
		return err
	}
	if err := file.Chmod(0o644); err != nil {
		_ = file.Close()
		return err
	}
	if err := file.Close(); err != nil {
		return err
	}
	return os.Rename(file.Name(), path)
}

func (e *Engine) ensureOpenRCService(ctx context.Context, bin string, groups []string) (bool, error) {
	if _, err := osexec.LookPath("setcap"); err != nil {
		if e.plat.Info().Family != "alpine" {
			return false, fmt.Errorf("配置 OpenRC Caddy 服务需要 setcap: %w", err)
		}
		if err := e.plat.Pkg().Install(ctx, []string{"libcap-setcap"}, io.Discard); err != nil {
			return false, fmt.Errorf("安装 Caddy 端口绑定所需的 libcap-setcap: %w", err)
		}
	}

	account, err := osuser.Lookup("caddy")
	if err != nil {
		return false, err
	}
	groupIDs, err := account.GroupIds()
	if err != nil {
		return false, err
	}
	var missing []string
	for _, name := range groups {
		group, err := osuser.LookupGroup(name)
		if err != nil {
			return false, err
		}
		if !slices.Contains(groupIDs, group.Gid) {
			missing = append(missing, name)
		}
	}

	if len(missing) > 0 {
		if _, err := osexec.LookPath("usermod"); err == nil {
			_, err = e.runner.Run(ctx, 10*time.Second, "usermod", "-aG", strings.Join(missing, ","), "caddy")
			if err != nil {
				return false, err
			}
		} else if e.plat.Info().Family == "alpine" {
			for _, name := range missing {
				if _, err := e.runner.Run(ctx, 10*time.Second, "addgroup", "caddy", name); err != nil {
					return false, err
				}
			}
		} else {
			return false, fmt.Errorf("找不到 usermod: %w", err)
		}
	}

	spec := e.serviceSpec(bin)
	spec.RuntimeDirectory = filepath.Dir(e.adminSock)
	spec.LogPath = "/var/lib/caddy/zeropanel.log"
	spec.EnvFile = filepath.Join(filepath.Dir(e.configFile), "zeropanel.env")
	env := []byte("HOME=/var/lib/caddy\nXDG_DATA_HOME=/var/lib/caddy\nXDG_CONFIG_HOME=/var/lib/caddy/config\n")
	if old, _ := readFileOptional(spec.EnvFile); !bytes.Equal(old, env) {
		if err := writeServiceFile(spec.EnvFile, env); err != nil {
			return false, err
		}
	}
	script, _ := readFileOptional("/etc/init.d/caddy")
	scriptChanged := string(script) != svc.RenderOpenRCScript(spec)
	// The binary may have been replaced by an upgrade, which clears file capabilities.
	if _, err := e.runner.Run(ctx, 10*time.Second, "setcap", "cap_net_bind_service=+ep", bin); err != nil {
		return false, err
	}
	if scriptChanged {
		if err := e.plat.Service().Install(spec); err != nil {
			return false, err
		}
	}
	return scriptChanged || len(missing) > 0, nil
}

func (e *Engine) serviceSpec(bin string) system.ServiceSpec {
	return system.ServiceSpec{
		Name:        "caddy",
		Description: "Caddy Web Server (Managed by ZeroPanel)",
		User:        "caddy",
		Group:       "caddy",
		WorkingDir:  "/var/lib/caddy",
		Binary:      bin,
		Args:        []string{"run", "--config", e.configFile},
	}
}

func (e *Engine) installOfficialReleaseBinary(ctx context.Context, ver string, cli *http.Client, out io.Writer) error {
	if cli == nil {
		cli = &http.Client{Timeout: 5 * time.Minute}
	}
	arch := e.plat.Info().Arch
	if arch != "amd64" && arch != "arm64" {
		return fmt.Errorf("不支持的 CPU 架构 %q (仅支持 amd64 / arm64)", arch)
	}

	tarName := fmt.Sprintf("caddy_%s_linux_%s.tar.gz", ver, arch)
	baseURL := fmt.Sprintf("https://github.com/caddyserver/caddy/releases/download/v%s", ver)
	sumURL := fmt.Sprintf("%s/caddy_%s_checksums.txt", baseURL, ver)
	tarURL := fmt.Sprintf("%s/%s", baseURL, tarName)

	fmt.Fprintf(out, "==> 正在获取 Caddy v%s 官方 SHA-512 校验清单...\n", ver)
	sumBytes, err := downloadBytes(ctx, cli, sumURL, 256*1024)
	if err != nil {
		return fmt.Errorf("下载官方校验文件失败: %w", err)
	}

	fmt.Fprintf(out, "==> 正在下载 %s ...\n", tarName)
	tarBytes, err := downloadBytes(ctx, cli, tarURL, 96*1024*1024)
	if err != nil {
		return fmt.Errorf("下载 Caddy 预编译归档失败: %w", err)
	}

	fmt.Fprintln(out, "==> 正在校验 SHA-512 完整性并提取二进制...")
	binBytes, err := VerifyAndExtractCaddyTarball(tarBytes, string(sumBytes), tarName)
	if err != nil {
		return err
	}

	if _, _, err := e.resolveCaddyUser(); err != nil {
		return err
	}
	if err := os.MkdirAll("/usr/local/bin", 0o755); err != nil {
		return err
	}
	destBin := "/usr/local/bin/caddy"
	tmpBin := destBin + ".zp.tmp"
	if err := os.WriteFile(tmpBin, binBytes, 0o755); err != nil {
		return err
	}
	if err := os.Rename(tmpBin, destBin); err != nil {
		_ = os.Remove(tmpBin)
		return err
	}
	if _, err := os.Lstat("/usr/bin/caddy"); os.IsNotExist(err) {
		_ = os.Symlink(destBin, "/usr/bin/caddy")
	}

	if e.plat.Service().Name() == "openrc" {
		// The OpenRC service is registered with the runtime directory and group setup.
		return nil
	}
	fmt.Fprintln(out, "==> 正在注册 Caddy 系统守护服务...")
	return e.plat.Service().Install(e.serviceSpec(destBin))
}

// VerifyAndExtractCaddyTarball verifies tarBytes against checksums.txt (SHA-512) and returns the `caddy` binary bytes.
func VerifyAndExtractCaddyTarball(tarBytes []byte, checksumsTxt string, targetAssetName string) ([]byte, error) {
	var expectedHex string
	for _, line := range strings.Split(checksumsTxt, "\n") {
		fields := strings.Fields(strings.TrimSpace(line))
		if len(fields) >= 2 {
			fname := strings.TrimPrefix(fields[1], "*")
			if fname == targetAssetName {
				expectedHex = strings.ToLower(fields[0])
				break
			}
		}
	}
	if expectedHex == "" {
		return nil, fmt.Errorf("官方 checksums.txt 中未找到 %s 的校验条目", targetAssetName)
	}
	sum := sha512.Sum512(tarBytes)
	actualHex := hex.EncodeToString(sum[:])
	if actualHex != expectedHex {
		return nil, fmt.Errorf("Caddy 归档 SHA-512 校验失败 (期望 %s…, 实际 %s…)", expectedHex[:16], actualHex[:16])
	}

	gzr, err := gzip.NewReader(bytes.NewReader(tarBytes))
	if err != nil {
		return nil, fmt.Errorf("解压 gzip 失败: %w", err)
	}
	defer gzr.Close()

	tr := tar.NewReader(gzr)
	for {
		hdr, err := tr.Next()
		if err == io.EOF {
			break
		}
		if err != nil {
			return nil, fmt.Errorf("读取 tar 条目失败: %w", err)
		}
		if hdr.Typeflag == tar.TypeReg && filepath.Base(hdr.Name) == "caddy" {
			if hdr.Size <= 0 || hdr.Size > 128*1024*1024 {
				return nil, fmt.Errorf("异常的 caddy 二进制大小 (%d bytes)", hdr.Size)
			}
			data, err := io.ReadAll(io.LimitReader(tr, hdr.Size+1))
			if err != nil {
				return nil, err
			}
			return data, nil
		}
	}
	return nil, fmt.Errorf("归档 %s 中未找到 caddy 可执行文件", targetAssetName)
}

func downloadBytes(ctx context.Context, cli *http.Client, targetURL string, maxBytes int64) ([]byte, error) {
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, targetURL, nil)
	if err != nil {
		return nil, err
	}
	req.Header.Set("User-Agent", "ZeroPanel")
	resp, err := cli.Do(req)
	if err != nil {
		return nil, err
	}
	defer resp.Body.Close()
	if resp.StatusCode < 200 || resp.StatusCode >= 300 {
		return nil, fmt.Errorf("HTTP %d (%s)", resp.StatusCode, targetURL)
	}
	return io.ReadAll(io.LimitReader(resp.Body, maxBytes))
}

// Render builds a complete Caddy JSON configuration with panel-managed TLS certificates (automatic_https disabled per §9.2).
func (e *Engine) Render(sites []store.Site, certs map[int64]store.Certificate, acmeWebroot string) (*webserver.Bundle, error) {
	if acmeWebroot == "" {
		acmeWebroot = "/var/lib/zeropanel/acme-webroot"
	}

	var routes []map[string]any
	// Global HTTP-01 ACME webroot challenge route
	routes = append(routes, map[string]any{
		"match": []map[string]any{
			{"path": []string{"/.well-known/acme-challenge/*"}},
		},
		"handle": []map[string]any{
			{
				"handler": "file_server",
				"root":    acmeWebroot,
			},
		},
		"terminal": true,
	})

	usedCerts := make(map[int64]store.Certificate)
	hasTLS := false

	for _, site := range sites {
		if !site.Enabled || len(site.Domains) == 0 {
			continue
		}
		var hasCert bool
		if site.CertID > 0 {
			if c, ok := certs[site.CertID]; ok && c.CertPath != "" && c.KeyPath != "" {
				usedCerts[c.ID] = c
				hasCert = true
				hasTLS = true
			}
		}

		if hasCert && site.ForceHTTPS {
			routes = append(routes, map[string]any{
				"match": []map[string]any{
					{
						"host":     site.Domains,
						"protocol": "http",
					},
				},
				"handle": []map[string]any{
					{
						"handler":     "static_response",
						"status_code": 301,
						"headers": map[string][]string{
							"Location": {"https://{http.request.host}{http.request.uri}"},
						},
					},
				},
				"terminal": true,
			})
		}

		if rawTrim := strings.TrimSpace(site.RawWebConfig); rawTrim != "" {
			if !strings.HasPrefix(rawTrim, "{") {
				return nil, fmt.Errorf("站点 %q 当前锁定了 Nginx「完整配置覆盖」，切换至 Caddy 前请先在该站点的【配置预览】切回「标准模板生成」模式", site.Name)
			}
			var customDoc map[string]any
			if err := json.Unmarshal([]byte(rawTrim), &customDoc); err != nil {
				return nil, fmt.Errorf("站点 %q 自定义 Caddy JSON 解析失败: %w", site.Name, err)
			}
			if _, isFullApps := customDoc["apps"]; isFullApps && len(sites) == 1 {
				pretty, _ := json.MarshalIndent(customDoc, "", "  ")
				return &webserver.Bundle{Engine: "caddy", RawJSON: append(pretty, '\n')}, nil
			}
			if _, isRoute := customDoc["handle"]; isRoute {
				routes = append(routes, customDoc)
				continue
			}
		}

		var handlers []map[string]any
		if site.GzipEnabled {
			handlers = append(handlers, map[string]any{
				"handler":   "encode",
				"encodings": map[string]any{"gzip": map[string]any{}},
			})
		}

		switch site.SiteType {
		case "static":
			if strings.TrimSpace(site.RootDir) == "" {
				return nil, fmt.Errorf("静态站点 %q 必须指定根目录", site.Name)
			}
			indexNames := strings.Fields(site.IndexFiles)
			if len(indexNames) == 0 {
				indexNames = []string{"index.html", "index.htm"}
			}
			handlers = append(handlers, map[string]any{
				"handler":     "file_server",
				"root":        site.RootDir,
				"index_names": indexNames,
			})

		case "proxy", "java", "python":
			upstream := strings.TrimSpace(site.ProxyUpstream)
			if upstream == "" && site.AppPort > 0 {
				upstream = fmt.Sprintf("http://127.0.0.1:%d", site.AppPort)
			}
			dialAddr, scheme, err := parseCaddyUpstream(upstream)
			if err != nil {
				return nil, fmt.Errorf("站点 %q 上游地址无效: %w", site.Name, err)
			}
			rp := map[string]any{
				"handler":   "reverse_proxy",
				"upstreams": []map[string]any{{"dial": dialAddr}},
			}
			if scheme == "https" {
				rp["transport"] = map[string]any{
					"protocol": "http",
					"tls":      map[string]any{},
				}
			}
			handlers = append(handlers, rp)

		case "php":
			sockPath := filepath.Join(e.runDir, "php", fmt.Sprintf("site-%d.sock", site.ID))
			handlers = append(handlers,
				map[string]any{
					"handler": "vars",
					"root":    site.RootDir,
				},
				map[string]any{
					"handler":   "reverse_proxy",
					"upstreams": []map[string]any{{"dial": "unix/" + sockPath}},
					"transport": map[string]any{
						"protocol":   "fastcgi",
						"split_path": []string{".php"},
						"root":       site.RootDir,
					},
				},
				map[string]any{
					"handler": "file_server",
					"root":    site.RootDir,
				},
			)

		default:
			return nil, fmt.Errorf("未知站点类型 %q", site.SiteType)
		}

		routes = append(routes, map[string]any{
			"match": []map[string]any{
				{"host": site.Domains},
			},
			"handle":   handlers,
			"terminal": true,
		})
	}

	listenAddrs := []string{":80"}
	if hasTLS {
		listenAddrs = []string{":80", ":443"}
	}

	apps := map[string]any{
		"http": map[string]any{
			"servers": map[string]any{
				"zeropanel": map[string]any{
					"listen": listenAddrs,
					"automatic_https": map[string]any{
						"disable": true,
					},
					"routes": routes,
				},
			},
		},
	}

	if len(usedCerts) > 0 {
		var loadFiles []map[string]any
		for _, c := range usedCerts {
			loadFiles = append(loadFiles, map[string]any{
				"certificate": c.CertPath,
				"key":         c.KeyPath,
			})
		}
		apps["tls"] = map[string]any{
			"certificates": map[string]any{
				"load_files": loadFiles,
			},
		}
	}

	doc := map[string]any{
		"admin": map[string]any{
			"listen": "unix/" + e.adminSock,
		},
		"apps": apps,
	}

	raw, err := json.MarshalIndent(doc, "", "  ")
	if err != nil {
		return nil, err
	}

	return &webserver.Bundle{
		Engine:  "caddy",
		RawJSON: raw,
		Files: map[string][]byte{
			"zeropanel.json": raw,
		},
	}, nil
}

func parseCaddyUpstream(rawURL string) (dialAddr string, scheme string, err error) {
	u, err := url.Parse(strings.TrimSpace(rawURL))
	if err != nil || (u.Scheme != "http" && u.Scheme != "https") || u.Host == "" {
		return "", "", fmt.Errorf("必须为 http:// 或 https:// 地址")
	}
	hostPort := u.Host
	if !strings.Contains(hostPort, ":") {
		if u.Scheme == "https" {
			hostPort += ":443"
		} else {
			hostPort += ":80"
		}
	}
	return hostPort, u.Scheme, nil
}

func (e *Engine) Validate(b *webserver.Bundle) error {
	var parsed map[string]any
	if err := json.Unmarshal(b.RawJSON, &parsed); err != nil {
		return err
	}
	if os.Geteuid() != 0 {
		return nil
	}
	if _, err := osexec.LookPath("caddy"); err != nil {
		return nil
	}
	tmp, err := os.CreateTemp("", "zp-caddy-*.json")
	if err != nil {
		return err
	}
	tmpName := tmp.Name()
	defer os.Remove(tmpName)
	_, _ = tmp.Write(b.RawJSON)
	_ = tmp.Close()
	_, err = e.runner.Run(context.Background(), 15*time.Second, "caddy", "validate", "--config", tmpName)
	return err
}

// Apply writes persistent JSON config AND posts to Caddy Admin API over Unix socket with automatic rollback (§9.2).
func (e *Engine) Apply(b *webserver.Bundle) error {
	if err := os.MkdirAll(filepath.Dir(e.configFile), 0o750); err != nil {
		return err
	}
	prevBytes, hadPrev := readFileOptional(e.configFile)
	caddyUID, caddyGID, err := e.resolveCaddyUser()
	if err != nil {
		return err
	}

	tmp := e.configFile + ".tmp"
	if err := os.WriteFile(tmp, b.RawJSON, 0o640); err != nil {
		return err
	}
	if os.Geteuid() == 0 && caddyGID > 0 {
		_ = os.Chown(tmp, 0, caddyGID)
		_ = os.Chmod(tmp, 0o640)
	}
	if err := os.Rename(tmp, e.configFile); err != nil {
		_ = os.Remove(tmp)
		return err
	}
	e.syncCaddyRuntimePermissions(caddyUID, caddyGID)

	rollback := func() {
		if hadPrev {
			_ = os.WriteFile(e.configFile, prevBytes, 0o640)
			if os.Geteuid() == 0 && caddyGID > 0 {
				_ = os.Chown(e.configFile, 0, caddyGID)
				_ = os.Chmod(e.configFile, 0o640)
			}
			_ = e.postAdminLoad(prevBytes)
		} else {
			_ = os.Remove(e.configFile)
		}
	}

	if err := e.Validate(b); err != nil {
		rollback()
		return fmt.Errorf("Caddy 配置校验失败，已自动回滚: %w", err)
	}

	if os.Geteuid() == 0 {
		if st, _ := e.Detect(); st.Installed {
			if err := e.Reload(); err != nil {
				rollback()
				return fmt.Errorf("Caddy 加载失败，已自动回滚: %w", err)
			}
		}
	}
	return nil
}

func (e *Engine) Reload() error {
	if os.Geteuid() != 0 {
		return nil
	}
	changed, err := e.ensureManagedServiceOverride(context.Background())
	if err != nil {
		return err
	}
	st, _ := e.plat.Service().Status("caddy")
	if changed && st.Running {
		return e.plat.Service().Restart("caddy")
	}
	raw, err := os.ReadFile(e.configFile)
	if err == nil {
		if e.postAdminLoad(raw) == nil {
			return nil
		}
	}
	if !st.Running {
		return e.plat.Service().Start("caddy")
	}
	if e.plat.Service().Name() == "openrc" {
		bin, _ := lookCaddyBin()
		_, err := e.runner.Run(context.Background(), 15*time.Second, bin,
			"reload", "--address", "unix/"+e.adminSock, "--config", e.configFile, "--force")
		return err
	}
	return e.plat.Service().Reload("caddy")
}

func (e *Engine) postAdminLoad(rawJSON []byte) error {
	sock := e.adminSock
	if _, err := os.Stat(sock); err != nil {
		return err
	}
	cli := &http.Client{
		Transport: &http.Transport{
			DialContext: func(ctx context.Context, _, _ string) (net.Conn, error) {
				var d net.Dialer
				return d.DialContext(ctx, "unix", sock)
			},
		},
		Timeout: 10 * time.Second,
	}
	req, err := http.NewRequest(http.MethodPost, "http://localhost/load", bytes.NewReader(rawJSON))
	if err != nil {
		return err
	}
	req.Header.Set("Content-Type", "application/json")
	resp, err := cli.Do(req)
	if err != nil {
		return err
	}
	defer resp.Body.Close()
	if resp.StatusCode >= 300 {
		body, _ := io.ReadAll(io.LimitReader(resp.Body, 4096))
		return fmt.Errorf("caddy admin /load returned %d: %s", resp.StatusCode, string(body))
	}
	return nil
}

func readFileOptional(p string) ([]byte, bool) {
	b, err := os.ReadFile(p)
	if err != nil {
		return nil, false
	}
	return b, true
}
