package nginx

import (
	"bytes"
	"context"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"os"
	osexec "os/exec"
	"path/filepath"
	"regexp"
	"strings"
	"time"

	"github.com/NotPeppa/ZeroPanel/internal/store"
	"github.com/NotPeppa/ZeroPanel/internal/system"
	sysExec "github.com/NotPeppa/ZeroPanel/internal/system/exec"
	"github.com/NotPeppa/ZeroPanel/internal/webserver"
)

var validDomainRe = regexp.MustCompile(`^(\*\.)?[a-zA-Z0-9]([a-zA-Z0-9-]{0,61}[a-zA-Z0-9])?(\.[a-zA-Z0-9]([a-zA-Z0-9-]{0,61}[a-zA-Z0-9])?)*$`)

const includeMarker = "# managed by zeropanel"

type Engine struct {
	plat       system.Platform
	runner     *sysExec.Runner
	baseDir    string // /etc/nginx/zeropanel in production, or <data_dir>/webserver/nginx in non-root dev
	mainConfig string // /etc/nginx/nginx.conf
	runDir     string // /run/zeropanel
}

func New(plat system.Platform, runner *sysExec.Runner, dataDir, runDir string) *Engine {
	baseDir := "/etc/nginx/zeropanel"
	mainConf := "/etc/nginx/nginx.conf"
	if os.Geteuid() != 0 {
		baseDir = filepath.Join(dataDir, "webserver", "nginx")
		mainConf = filepath.Join(baseDir, "nginx.conf")
	}
	if runDir == "" {
		runDir = "/run/zeropanel"
	}
	return &Engine{
		plat:       plat,
		runner:     runner,
		baseDir:    baseDir,
		mainConfig: mainConf,
		runDir:     runDir,
	}
}

func (e *Engine) ID() string   { return "nginx" }
func (e *Engine) Name() string { return "Nginx" }

func (e *Engine) Detect() (webserver.EngineStatus, error) {
	st := webserver.EngineStatus{
		ID:   "nginx",
		Name: "Nginx",
	}
	if _, err := osexec.LookPath("nginx"); err != nil {
		return st, nil
	}
	st.Installed = true
	if res, err := e.runner.Run(context.Background(), 5*time.Second, "nginx", "-v"); err == nil || res != nil {
		raw := strings.TrimSpace(res.Stderr + " " + res.Stdout)
		if idx := strings.Index(raw, "nginx/"); idx >= 0 {
			st.Version = strings.Fields(raw[idx+6:])[0]
		}
	}
	if svcSt, err := e.plat.Service().Status("nginx"); err == nil {
		st.Running = svcSt.Running
	}
	return st, nil
}

func (e *Engine) Install(ctx context.Context, out io.Writer) error {
	return e.InstallVersion(ctx, "", out)
}

func (e *Engine) VersionOptions(repoPolicy string) []webserver.VersionOption {
	info := e.plat.Info()
	distroOnly := repoPolicy == "distro_only"
	isAlpine := info.Family == "alpine"

	vendorSupported := !distroOnly && !isAlpine && (info.Family == "debian" || info.Family == "rhel" || info.OS != "linux")
	vendorReason := ""
	if isAlpine {
		vendorReason = "Alpine (musl libc) 请使用下方 apk 官方仓库原生版"
	} else if distroOnly {
		vendorReason = "当前已开启仅使用发行版自带源 (distro_only) 策略"
	}

	opts := []webserver.VersionOption{
		{
			Value:       "mainline",
			Label:       "Nginx 官方 Mainline 主线版 (1.27.x · 最新特性)",
			Description: "启用 nginx.org 官方 L2 软件源主线分支，上游推荐生产使用，支持最新 HTTP/3 与 TLS 特性",
			Source:      "vendor",
			Recommended: vendorSupported,
			Supported:   vendorSupported,
			Reason:      vendorReason,
		},
		{
			Value:       "stable",
			Label:       "Nginx 官方 Stable 稳定版 (1.26.x · 长期稳定)",
			Description: "启用 nginx.org 官方 L2 软件源稳定分支，仅接收关键安全与严重缺陷修复",
			Source:      "vendor",
			Recommended: false,
			Supported:   vendorSupported,
			Reason:      vendorReason,
		},
	}

	if info.Family == "rhel" {
		for _, stream := range []string{"1.24", "1.22", "1.20"} {
			opts = append(opts, webserver.VersionOption{
				Value:       "module:" + stream,
				Label:       fmt.Sprintf("RHEL AppStream 模块流 (Nginx %s · L1 原生源)", stream),
				Description: fmt.Sprintf("通过 dnf module enable nginx:%s 切换系统自带多版本流，免外部软件源", stream),
				Source:      "module",
				Recommended: distroOnly && stream == "1.24",
				Supported:   true,
			})
		}
	}

	opts = append(opts, webserver.VersionOption{
		Value:       "distro",
		Label:       "系统发行版默认源版本 (免外部仓库 · L1 原生源)",
		Description: "直接从当前系统默认 apt / dnf / apk 官方源安装，兼容所有架构与 L1 策略",
		Source:      "distro",
		Recommended: !vendorSupported && info.Family != "rhel",
		Supported:   true,
	})
	return opts
}

func (e *Engine) InstallVersion(ctx context.Context, version string, out io.Writer) error {
	if out == nil {
		out = io.Discard
	}
	track := strings.ToLower(strings.TrimSpace(version))
	info := e.plat.Info()
	if track == "" {
		if info.Family == "alpine" {
			track = "distro"
		} else if info.Family == "debian" || info.Family == "rhel" {
			track = "mainline"
		} else {
			track = "distro"
		}
	}

	switch {
	case track == "mainline" || track == "stable":
		if info.Family == "alpine" {
			return fmt.Errorf("Alpine Linux 不支持 nginx.org glibc 源，请选择系统默认源 (distro)")
		}
		if os.Geteuid() == 0 {
			if err := e.configureNginxOrgRepo(ctx, track, out); err != nil {
				return err
			}
		} else {
			fmt.Fprintf(out, "[dev-mode] 配置 nginx.org 官方源 (%s 分支)...\n", track)
		}
	case strings.HasPrefix(track, "module:"):
		stream := strings.TrimPrefix(track, "module:")
		if stream != "1.20" && stream != "1.22" && stream != "1.24" {
			return fmt.Errorf("不支持的 Nginx 模块流版本 %q", stream)
		}
		if os.Geteuid() == 0 && info.Family == "rhel" {
			_ = os.Remove("/etc/yum.repos.d/zeropanel-nginx.repo")
			fmt.Fprintf(out, "==> 正在切换 RHEL AppStream 模块流至 nginx:%s...\n", stream)
			_, _ = e.runner.Run(ctx, 30*time.Second, "dnf", "module", "reset", "-y", "nginx")
			if _, err := e.runner.Run(ctx, 30*time.Second, "dnf", "module", "enable", "-y", "nginx:"+stream); err != nil {
				return fmt.Errorf("启用模块流 nginx:%s 失败: %w", stream, err)
			}
		} else {
			fmt.Fprintf(out, "[dev-mode] 模拟启用模块流 nginx:%s...\n", stream)
		}
	case track == "distro":
		if os.Geteuid() == 0 {
			_ = os.Remove("/etc/apt/sources.list.d/zeropanel-nginx.list")
			_ = os.Remove("/etc/apt/preferences.d/99zeropanel-nginx")
			_ = os.Remove("/etc/yum.repos.d/zeropanel-nginx.repo")
		}
	default:
		return fmt.Errorf("不支持的 Nginx 版本分支 %q", version)
	}

	if err := e.plat.Pkg().Install(ctx, []string{"nginx"}, out); err != nil {
		return err
	}
	if os.Geteuid() == 0 {
		_ = e.plat.Firewall().AllowPort(80, "tcp")
		_ = e.plat.Firewall().AllowPort(443, "tcp+udp")
		if e.plat.MAC().Enforcing() {
			_ = e.plat.MAC().SetBoolean("httpd_can_network_connect", true)
		}
		_ = e.ensureMainInclude()
		_ = e.plat.Service().Enable("nginx")
		_ = e.plat.Service().Start("nginx")
	}
	return nil
}

func (e *Engine) configureNginxOrgRepo(ctx context.Context, track string, out io.Writer) error {
	info := e.plat.Info()
	switch info.Family {
	case "debian":
		distroID, codename := detectDebianCodename()
		if distroID != "debian" && distroID != "ubuntu" {
			distroID = "debian"
		}
		if codename == "" {
			return fmt.Errorf("无法从 /etc/os-release 识别发行版代号 (VERSION_CODENAME)，请改选系统默认源 (distro)")
		}
		fmt.Fprintf(out, "==> 正在配置 nginx.org 官方签名密钥与 %s (%s/%s) 软件源...\n", track, distroID, codename)
		keyBytes, err := fetchHTTPSBytes(ctx, "https://nginx.org/keys/nginx_signing.key", 256*1024)
		if err != nil {
			return fmt.Errorf("下载 nginx.org 官方 GPG 公钥失败: %w", err)
		}
		_ = os.MkdirAll("/etc/apt/keyrings", 0o755)
		keyPath := "/etc/apt/keyrings/zeropanel-nginx.asc"
		if err := os.WriteFile(keyPath, keyBytes, 0o644); err != nil {
			return err
		}
		pathPrefix := "packages"
		if track == "mainline" {
			pathPrefix = "packages/mainline"
		}
		listLine := fmt.Sprintf("deb [signed-by=%s] https://nginx.org/%s/%s %s nginx\n", keyPath, pathPrefix, distroID, codename)
		if err := os.WriteFile("/etc/apt/sources.list.d/zeropanel-nginx.list", []byte(listLine), 0o644); err != nil {
			return err
		}
		pin := "Package: *\nPin: origin nginx.org\nPin-Priority: 900\n"
		_ = os.WriteFile("/etc/apt/preferences.d/99zeropanel-nginx", []byte(pin), 0o644)
		return nil

	case "rhel":
		fmt.Fprintf(out, "==> 正在配置 nginx.org 官方 RPM 软件源 (%s 分支)...\n", track)
		_, _ = e.runner.Run(ctx, 30*time.Second, "dnf", "module", "reset", "-y", "nginx")
		basePath := "packages/centos"
		if track == "mainline" {
			basePath = "packages/mainline/centos"
		}
		repoContent := fmt.Sprintf(`[nginx-official]
name=nginx.org official %s repo
baseurl=https://nginx.org/%s/$releasever/$basearch/
gpgcheck=1
enabled=1
gpgkey=https://nginx.org/keys/nginx_signing.key
module_hotfixes=true
`, track, basePath)
		return os.WriteFile("/etc/yum.repos.d/zeropanel-nginx.repo", []byte(repoContent), 0o644)

	default:
		return fmt.Errorf("当前发行版 (%s) 暂不支持 nginx.org 官方源，请选择系统默认源 (distro)", info.Family)
	}
}

func detectDebianCodename() (distroID string, codename string) {
	raw, err := os.ReadFile("/etc/os-release")
	if err != nil {
		return "", ""
	}
	for _, line := range strings.Split(string(raw), "\n") {
		line = strings.TrimSpace(line)
		if strings.HasPrefix(line, "ID=") {
			distroID = strings.ToLower(strings.Trim(strings.TrimPrefix(line, "ID="), `"'`))
		} else if strings.HasPrefix(line, "VERSION_CODENAME=") {
			codename = strings.ToLower(strings.Trim(strings.TrimPrefix(line, "VERSION_CODENAME="), `"'`))
		}
	}
	return distroID, codename
}

func fetchHTTPSBytes(ctx context.Context, targetURL string, maxBytes int64) ([]byte, error) {
	cli := &http.Client{Timeout: 20 * time.Second}
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, targetURL, nil)
	if err != nil {
		return nil, err
	}
	resp, err := cli.Do(req)
	if err != nil {
		return nil, err
	}
	defer resp.Body.Close()
	if resp.StatusCode < 200 || resp.StatusCode >= 300 {
		return nil, fmt.Errorf("HTTP %d from %s", resp.StatusCode, targetURL)
	}
	return io.ReadAll(io.LimitReader(resp.Body, maxBytes))
}

func (e *Engine) Render(sites []store.Site, certs map[int64]store.Certificate, acmeWebroot string) (*webserver.Bundle, error) {
	if acmeWebroot == "" {
		acmeWebroot = "/var/lib/zeropanel/acme-webroot"
	}
	files := make(map[string][]byte)

	for _, site := range sites {
		if !site.Enabled {
			continue
		}
		conf, err := e.renderSiteConf(site, certs, acmeWebroot)
		if err != nil {
			return nil, fmt.Errorf("render site %q: %w", site.Name, err)
		}
		files[fmt.Sprintf("sites/%d.conf", site.ID)] = []byte(conf)
	}

	return &webserver.Bundle{
		Engine: "nginx",
		Files:  files,
	}, nil
}

func ValidateRawNginxConfig(raw string) error {
	trimmed := strings.TrimSpace(raw)
	if trimmed == "" {
		return fmt.Errorf("自定义完整 Nginx 配置不能为空")
	}
	if !strings.Contains(trimmed, "server") {
		return fmt.Errorf("自定义完整 Nginx 配置中至少需要包含 server { ... } 配置块")
	}
	openBraces := 0
	for _, line := range strings.Split(trimmed, "\n") {
		code := line
		if idx := strings.Index(code, "#"); idx >= 0 {
			code = code[:idx]
		}
		for _, ch := range code {
			if ch == '{' {
				openBraces++
			} else if ch == '}' {
				openBraces--
				if openBraces < 0 {
					return fmt.Errorf("Nginx 配置语法错误：存在多余的右花括号 '}'")
				}
			}
		}
	}
	if openBraces != 0 {
		return fmt.Errorf("Nginx 配置语法错误：花括号 '{' 与 '}' 未闭合匹配")
	}
	return nil
}

func (e *Engine) renderSiteConf(site store.Site, certs map[int64]store.Certificate, acmeWebroot string) (string, error) {
	if rawTrim := strings.TrimSpace(site.RawWebConfig); rawTrim != "" {
		if strings.HasPrefix(rawTrim, "{") {
			return "", fmt.Errorf("站点 %q 当前锁定了 Caddy JSON「完整配置覆盖」，切换至 Nginx 前请先在该站点的【配置预览】切回「标准模板生成」模式", site.Name)
		}
		if err := ValidateRawNginxConfig(site.RawWebConfig); err != nil {
			return "", err
		}
		return strings.TrimRight(site.RawWebConfig, "\r\n") + "\n", nil
	}
	if len(site.Domains) == 0 {
		return "", fmt.Errorf("站点至少需要绑定一个域名")
	}
	for _, d := range site.Domains {
		if !validDomainRe.MatchString(d) && d != "_" && d != "localhost" {
			return "", fmt.Errorf("非法域名 %q", d)
		}
	}
	serverNames := strings.Join(site.Domains, " ")

	var cert *store.Certificate
	if site.CertID > 0 {
		if c, ok := certs[site.CertID]; ok && c.CertPath != "" && c.KeyPath != "" {
			cert = &c
		}
	}

	safeSiteName := strings.NewReplacer("\r", " ", "\n", " ").Replace(site.Name)
	var b bytes.Buffer
	fmt.Fprintf(&b, "# Managed by ZeroPanel - Site #%d (%s)\n", site.ID, safeSiteName)
	fmt.Fprintf(&b, "# Do not edit this file directly; use Custom Snippet in ZeroPanel.\n\n")

	// When ForceHTTPS is enabled with a valid cert, emit a dedicated port 80 ACME + 301 block.
	if cert != nil && site.ForceHTTPS {
		fmt.Fprintf(&b, "server {\n")
		fmt.Fprintf(&b, "    listen 80;\n")
		fmt.Fprintf(&b, "    server_name %s;\n\n", serverNames)
		writeACMELocation(&b, acmeWebroot)
		fmt.Fprintf(&b, "    location / {\n")
		fmt.Fprintf(&b, "        return 301 https://$host$request_uri;\n")
		fmt.Fprintf(&b, "    }\n")
		fmt.Fprintf(&b, "}\n\n")
	}

	fmt.Fprintf(&b, "server {\n")
	if cert == nil || !site.ForceHTTPS {
		fmt.Fprintf(&b, "    listen 80;\n")
	}
	if cert != nil {
		fmt.Fprintf(&b, "    listen 443 ssl;\n")
		if site.HTTP2Enabled {
			fmt.Fprintf(&b, "    http2 on;\n")
		}
		fmt.Fprintf(&b, "    ssl_certificate     %s;\n", cert.CertPath)
		fmt.Fprintf(&b, "    ssl_certificate_key %s;\n", cert.KeyPath)
		fmt.Fprintf(&b, "    ssl_protocols       TLSv1.2 TLSv1.3;\n")
		fmt.Fprintf(&b, "    ssl_session_cache   shared:SSL:10m;\n")
	}
	fmt.Fprintf(&b, "    server_name %s;\n\n", serverNames)

	if site.GzipEnabled {
		fmt.Fprintf(&b, "    gzip on;\n")
		fmt.Fprintf(&b, "    gzip_types text/plain text/css application/json application/javascript text/xml image/svg+xml;\n\n")
	}

	writeACMELocation(&b, acmeWebroot)

	indexList := strings.TrimSpace(site.IndexFiles)
	if indexList == "" {
		indexList = "index.html index.htm"
	}
	if strings.ContainsAny(indexList, "\r\n;{}") {
		return "", fmt.Errorf("无效索引文件列表 %q", indexList)
	}

	switch site.SiteType {
	case "static":
		if strings.TrimSpace(site.RootDir) == "" || strings.ContainsAny(site.RootDir, "\r\n;{}") {
			return "", fmt.Errorf("静态站点必须设置有效的根目录")
		}
		fmt.Fprintf(&b, "    root %s;\n", site.RootDir)
		fmt.Fprintf(&b, "    disable_symlinks if_not_owner from=$document_root;\n")
		fmt.Fprintf(&b, "    index %s;\n\n", indexList)
		fmt.Fprintf(&b, "    location / {\n")
		fmt.Fprintf(&b, "        try_files $uri $uri/ =404;\n")
		fmt.Fprintf(&b, "    }\n")

	case "proxy", "java", "python":
		upstream := strings.TrimSpace(site.ProxyUpstream)
		if upstream == "" && site.AppPort > 0 {
			upstream = fmt.Sprintf("http://127.0.0.1:%d", site.AppPort)
		}
		if strings.ContainsAny(upstream, " \t\r\n;{}") {
			return "", fmt.Errorf("无效反向代理上游地址 %q", upstream)
		}
		u, err := url.Parse(upstream)
		if err != nil || (u.Scheme != "http" && u.Scheme != "https") || u.Host == "" {
			return "", fmt.Errorf("无效反向代理上游地址 %q", upstream)
		}
		fmt.Fprintf(&b, "    location / {\n")
		fmt.Fprintf(&b, "        proxy_pass %s;\n", upstream)
		fmt.Fprintf(&b, "        proxy_http_version 1.1;\n")
		fmt.Fprintf(&b, "        proxy_set_header Host $host;\n")
		fmt.Fprintf(&b, "        proxy_set_header X-Real-IP $remote_addr;\n")
		fmt.Fprintf(&b, "        proxy_set_header X-Forwarded-For $proxy_add_x_forwarded_for;\n")
		fmt.Fprintf(&b, "        proxy_set_header X-Forwarded-Proto $scheme;\n")
		fmt.Fprintf(&b, "        proxy_set_header Upgrade $http_upgrade;\n")
		fmt.Fprintf(&b, "        proxy_set_header Connection \"upgrade\";\n")
		fmt.Fprintf(&b, "    }\n")

	case "php":
		if strings.TrimSpace(site.RootDir) == "" || strings.ContainsAny(site.RootDir, "\r\n;{}") {
			return "", fmt.Errorf("PHP 站点必须设置有效的根目录")
		}
		sockPath := filepath.Join(e.runDir, "php", fmt.Sprintf("site-%d.sock", site.ID))
		fmt.Fprintf(&b, "    root %s;\n", site.RootDir)
		fmt.Fprintf(&b, "    disable_symlinks if_not_owner from=$document_root;\n")
		fmt.Fprintf(&b, "    index index.php %s;\n\n", indexList)
		fmt.Fprintf(&b, "    location / {\n")
		fmt.Fprintf(&b, "        try_files $uri $uri/ /index.php?$query_string;\n")
		fmt.Fprintf(&b, "    }\n\n")
		fmt.Fprintf(&b, "    location ~ \\.php$ {\n")
		fmt.Fprintf(&b, "        include fastcgi_params;\n")
		fmt.Fprintf(&b, "        fastcgi_param SCRIPT_FILENAME $document_root$fastcgi_script_name;\n")
		fmt.Fprintf(&b, "        fastcgi_pass unix:%s;\n", sockPath)
		fmt.Fprintf(&b, "    }\n")

	default:
		return "", fmt.Errorf("未知站点类型 %q", site.SiteType)
	}

	if snippet := strings.TrimSpace(site.CustomConfig); snippet != "" {
		fmt.Fprintf(&b, "\n    # --- BEGIN USER CUSTOM SNIPPET ---\n")
		for _, line := range strings.Split(snippet, "\n") {
			fmt.Fprintf(&b, "    %s\n", line)
		}
		fmt.Fprintf(&b, "    # --- END USER CUSTOM SNIPPET ---\n")
	}

	fmt.Fprintf(&b, "}\n")
	return b.String(), nil
}

func writeACMELocation(b *bytes.Buffer, acmeWebroot string) {
	fmt.Fprintf(b, "    location ^~ /.well-known/acme-challenge/ {\n")
	fmt.Fprintf(b, "        root %s;\n", acmeWebroot)
	fmt.Fprintf(b, "        default_type \"text/plain\";\n")
	fmt.Fprintf(b, "    }\n\n")
}

func (e *Engine) Validate(b *webserver.Bundle) error {
	if os.Geteuid() != 0 {
		return nil
	}
	if _, err := osexec.LookPath("nginx"); err != nil {
		return nil
	}
	// When a bundle is provided and main nginx.conf exists, stage into an isolated temp dir
	// so `nginx -t` validates the candidate bundle BEFORE touching /etc/nginx or stopping Caddy.
	if b != nil && e.mainConfig != "" {
		if mainBytes, err := os.ReadFile(e.mainConfig); err == nil {
			tmpDir, tErr := os.MkdirTemp("", "zp-nginx-check-*")
			if tErr == nil {
				defer os.RemoveAll(tmpDir)
				tmpSitesDir := filepath.Join(tmpDir, "sites")
				if os.MkdirAll(tmpSitesDir, 0o755) == nil {
					writeOK := true
					for rel, data := range b.Files {
						if os.WriteFile(filepath.Join(tmpSitesDir, filepath.Base(rel)), data, 0o644) != nil {
							writeOK = false
							break
						}
					}
					if writeOK {
						prodInclude := fmt.Sprintf("include %s;", filepath.Join(e.baseDir, "sites", "*.conf"))
						tmpInclude := fmt.Sprintf("include %s;", filepath.Join(tmpSitesDir, "*.conf"))
						content := string(mainBytes)
						if strings.Contains(content, prodInclude) {
							content = strings.ReplaceAll(content, prodInclude, tmpInclude)
						} else if idx := strings.Index(content, "http {"); idx >= 0 {
							braceIdx := strings.IndexByte(content[idx:], '{') + idx + 1
							content = content[:braceIdx] + "\n    " + tmpInclude + "\n" + content[braceIdx:]
						} else if idx := strings.Index(content, "http{"); idx >= 0 {
							braceIdx := strings.IndexByte(content[idx:], '{') + idx + 1
							content = content[:braceIdx] + "\n    " + tmpInclude + "\n" + content[braceIdx:]
						}
						tmpMain := filepath.Join(tmpDir, "nginx.conf")
						if os.WriteFile(tmpMain, []byte(content), 0o644) == nil {
							_, runErr := e.runner.Run(context.Background(), 15*time.Second, "nginx", "-t", "-p", filepath.Dir(e.mainConfig), "-c", tmpMain)
							return runErr
						}
					}
				}
			}
		}
	}
	_, err := e.runner.Run(context.Background(), 15*time.Second, "nginx", "-t")
	return err
}

// Apply atomically replaces /etc/nginx/zeropanel/sites, validates with `nginx -t`, reloads, and auto-rolls back on failure (§9.2).
func (e *Engine) Apply(b *webserver.Bundle) error {
	sitesDir := filepath.Join(e.baseDir, "sites")
	stageDir := filepath.Join(e.baseDir, "sites.staging")
	backupDir := filepath.Join(e.baseDir, "sites.prev")

	if err := os.MkdirAll(e.baseDir, 0o755); err != nil {
		return err
	}
	_ = os.RemoveAll(stageDir)
	if err := os.MkdirAll(stageDir, 0o755); err != nil {
		return err
	}

	for rel, data := range b.Files {
		name := filepath.Base(rel)
		if err := os.WriteFile(filepath.Join(stageDir, name), data, 0o644); err != nil {
			_ = os.RemoveAll(stageDir)
			return err
		}
	}

	if os.Geteuid() == 0 {
		_ = e.ensureMainInclude()
	}

	_ = os.RemoveAll(backupDir)
	hadExisting := false
	if _, err := os.Stat(sitesDir); err == nil {
		hadExisting = true
		if err := os.Rename(sitesDir, backupDir); err != nil {
			_ = os.RemoveAll(stageDir)
			return err
		}
	}

	if err := os.Rename(stageDir, sitesDir); err != nil {
		if hadExisting {
			_ = os.Rename(backupDir, sitesDir)
		}
		return err
	}

	rollback := func() {
		_ = os.RemoveAll(sitesDir)
		if hadExisting {
			_ = os.Rename(backupDir, sitesDir)
		} else {
			_ = os.MkdirAll(sitesDir, 0o755)
		}
	}

	if err := e.Validate(b); err != nil {
		rollback()
		return fmt.Errorf("Nginx 配置语法校验未通过，已自动回滚: %w", err)
	}

	if os.Geteuid() == 0 {
		if st, _ := e.Detect(); st.Installed {
			if err := e.Reload(); err != nil {
				rollback()
				_ = e.Reload()
				return fmt.Errorf("Nginx 重载失败，已自动回滚: %w", err)
			}
		}
	}

	_ = os.RemoveAll(backupDir)
	return nil
}

func (e *Engine) Reload() error {
	if os.Geteuid() != 0 {
		return nil
	}
	st, _ := e.plat.Service().Status("nginx")
	if !st.Running {
		return e.plat.Service().Start("nginx")
	}
	return e.plat.Service().Reload("nginx")
}

func (e *Engine) ensureMainInclude() error {
	raw, err := os.ReadFile(e.mainConfig)
	if err != nil {
		return nil
	}
	includeLine := fmt.Sprintf("include %s;", filepath.Join(e.baseDir, "sites", "*.conf"))
	content := string(raw)
	if strings.Contains(content, includeLine) {
		return nil
	}
	idx := strings.Index(content, "http {")
	if idx < 0 {
		idx = strings.Index(content, "http{")
	}
	if idx < 0 {
		return nil
	}
	braceIdx := strings.IndexByte(content[idx:], '{') + idx + 1
	injected := content[:braceIdx] + "\n    " + includeMarker + "\n    " + includeLine + "\n" + content[braceIdx:]
	tmp := e.mainConfig + ".zp.tmp"
	if err := os.WriteFile(tmp, []byte(injected), 0o644); err != nil {
		return err
	}
	return os.Rename(tmp, e.mainConfig)
}
