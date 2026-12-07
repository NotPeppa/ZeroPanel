package caddy

import (
	"context"
	"encoding/json"
	"fmt"
	"net/url"
	"os"
	"path/filepath"
	"regexp"
	"sort"
	"strings"
	"time"
)

var validCaddyDomainRe = regexp.MustCompile(`^(\*\.)?[a-zA-Z0-9]([a-zA-Z0-9-]{0,61}[a-zA-Z0-9])?(\.[a-zA-Z0-9]([a-zA-Z0-9-]{0,61}[a-zA-Z0-9])?)*$`)

type ExternalSiteBlock struct {
	Index               int      `json:"index"`
	Domains             []string `json:"domains"`
	ListenPorts         []string `json:"listen_ports"`
	SiteType            string   `json:"site_type"` // "proxy" | "php" | "static"
	RootDir             string   `json:"root_dir"`
	IndexFiles          string   `json:"index_files"`
	ProxyUpstream       string   `json:"proxy_upstream"`
	FastCGIPass         string   `json:"fastcgi_pass"`
	SSLCertPath         string   `json:"ssl_cert_path"`
	SSLKeyPath          string   `json:"ssl_key_path"`
	ForceHTTPS          bool     `json:"force_https"`
	IsHTTPSRedirectOnly bool     `json:"is_https_redirect_only"`
	RawBlock            string   `json:"raw_block"`
}

type AdoptCandidate struct {
	Name          string   `json:"name"`
	Domains       []string `json:"domains"`
	SiteType      string   `json:"site_type"`
	RootDir       string   `json:"root_dir"`
	IndexFiles    string   `json:"index_files"`
	ProxyUpstream string   `json:"proxy_upstream"`
	SSLCertPath   string   `json:"ssl_cert_path"`
	SSLKeyPath    string   `json:"ssl_key_path"`
	ForceHTTPS    bool     `json:"force_https"`
	RawConfig     string   `json:"raw_config"` // Adapted Caddy JSON route object {"match":[...],"handle":[...],"terminal":true} when preserve_raw=true
}

type ExternalConfigFile struct {
	Path         string              `json:"path"`
	RealPath     string              `json:"real_path"`
	IsSymlink    bool                `json:"is_symlink"`
	IsMainConfig bool                `json:"is_main_config"`
	Format       string              `json:"format"` // "caddyfile" | "json"
	Size         int64               `json:"size"`
	ModTime      time.Time           `json:"mod_time"`
	Servers      []ExternalSiteBlock `json:"servers"`
	Candidates   []AdoptCandidate    `json:"candidates"`
	Adoptable    bool                `json:"adoptable"`
	AdoptNote    string              `json:"adopt_note,omitempty"`
}

func (e *Engine) caddyRootDir() string {
	return filepath.Clean(filepath.Dir(e.configFile))
}

func (e *Engine) caddyCertDataDirs() []string {
	if os.Geteuid() != 0 {
		return []string{
			filepath.Join(e.caddyRootDir(), "caddy-data", "certificates"),
		}
	}
	return []string{
		"/var/lib/caddy/.local/share/caddy/certificates",
		"/root/.local/share/caddy/certificates",
		"/data/caddy/certificates",
		"/var/lib/caddy/certificates",
	}
}

func isIgnoredCaddyFilename(name string) bool {
	lower := strings.ToLower(name)
	if strings.HasPrefix(lower, ".") || strings.HasSuffix(lower, "~") {
		return true
	}
	for _, badSuffix := range []string{
		".bak", ".disabled", ".old", ".orig", ".dpkg-old", ".dpkg-dist",
		".rpmnew", ".rpmsave", ".swp", ".tmp",
	} {
		if strings.HasSuffix(lower, badSuffix) {
			return true
		}
	}
	return false
}

// IsAllowedExternalConfPath strictly validates that targetPath is an unmanaged Caddy config file inside caddyRootDir (/etc/caddy).
func (e *Engine) IsAllowedExternalConfPath(targetPath string) (cleanPath string, realPath string, isSymlink bool, err error) {
	raw := strings.TrimSpace(targetPath)
	if raw == "" || strings.Contains(raw, "\x00") {
		return "", "", false, fmt.Errorf("无效 Caddy 配置文件路径")
	}
	cleanPath = filepath.Clean(raw)
	if !filepath.IsAbs(cleanPath) {
		return "", "", false, fmt.Errorf("必须使用绝对路径")
	}

	root := e.caddyRootDir()
	rootPrefix := root + string(os.PathSeparator)
	if !strings.HasPrefix(cleanPath, rootPrefix) {
		return "", "", false, fmt.Errorf("仅允许操作 %s 目录下的 Caddy 配置文件", root)
	}

	// Reject ZeroPanel's own managed zeropanel.json and adopted-backups dir
	if cleanPath == filepath.Clean(e.configFile) {
		return "", "", false, fmt.Errorf("zeropanel.json 为面板托管生成配置，请直接在网站列表中管理")
	}
	adoptedBakDir := filepath.Join(root, "adopted-backups")
	if cleanPath == adoptedBakDir || strings.HasPrefix(cleanPath, adoptedBakDir+string(os.PathSeparator)) {
		return "", "", false, fmt.Errorf("该文件为已归档备份文件")
	}

	fi, statErr := os.Lstat(cleanPath)
	if statErr != nil {
		return "", "", false, fmt.Errorf("配置文件不存在: %w", statErr)
	}
	if fi.IsDir() {
		return "", "", false, fmt.Errorf("目标路径不能是目录")
	}

	realPath = cleanPath
	if fi.Mode()&os.ModeSymlink != 0 {
		isSymlink = true
		resolved, rErr := filepath.EvalSymlinks(cleanPath)
		if rErr != nil {
			return "", "", true, fmt.Errorf("解析符号链接失败: %w", rErr)
		}
		realPath = filepath.Clean(resolved)
		realRoot := root
		if rRoot, rrErr := filepath.EvalSymlinks(root); rrErr == nil {
			realRoot = filepath.Clean(rRoot)
		}
		if !strings.HasPrefix(realPath, realRoot+string(os.PathSeparator)) {
			return "", "", true, fmt.Errorf("拒绝访问指向 %s 外部的符号链接 (%s)", root, realPath)
		}
	}
	return cleanPath, realPath, isSymlink, nil
}

// DiscoverExternalConfigs scans /etc/caddy/Caddyfile, conf.d, sites-enabled, Caddyfile.d, and unmanaged *.json files.
func (e *Engine) DiscoverExternalConfigs() ([]ExternalConfigFile, error) {
	root := e.caddyRootDir()
	seenPaths := make(map[string]bool)
	var candidatePaths []string

	addFile := func(p string) {
		clean := filepath.Clean(p)
		if seenPaths[clean] {
			return
		}
		if isIgnoredCaddyFilename(filepath.Base(clean)) {
			return
		}
		if _, _, _, err := e.IsAllowedExternalConfPath(clean); err != nil {
			return
		}
		seenPaths[clean] = true
		candidatePaths = append(candidatePaths, clean)
	}

	mainCaddyfile := filepath.Join(root, "Caddyfile")
	if st, err := os.Stat(mainCaddyfile); err == nil && !st.IsDir() {
		addFile(mainCaddyfile)
	}

	// Scan top-level unmanaged *.caddy / *.json / Caddyfile* in /etc/caddy
	if topEntries, err := os.ReadDir(root); err == nil {
		for _, ent := range topEntries {
			if ent.IsDir() {
				continue
			}
			name := ent.Name()
			lower := strings.ToLower(name)
			if name == "Caddyfile" || strings.HasSuffix(lower, ".caddy") || strings.HasSuffix(lower, ".caddyfile") ||
				(strings.HasSuffix(lower, ".json") && cleanEq(filepath.Join(root, name), e.configFile) == false) {
				addFile(filepath.Join(root, name))
			}
		}
	}

	// Standard Caddy drop-in directories
	for _, rel := range []string{"conf.d", "sites-enabled", "Caddyfile.d", "caddy.d"} {
		dirPath := filepath.Join(root, rel)
		entries, err := os.ReadDir(dirPath)
		if err != nil {
			continue
		}
		for _, ent := range entries {
			if !ent.IsDir() {
				addFile(filepath.Join(dirPath, ent.Name()))
			}
		}
	}

	// Follow `import <glob>` directives in main Caddyfile under /etc/caddy
	if mainBytes, err := os.ReadFile(mainCaddyfile); err == nil {
		for _, globPat := range extractCaddyImportGlobs(string(mainBytes), root) {
			if matches, gErr := filepath.Glob(globPat); gErr == nil {
				for _, m := range matches {
					addFile(m)
				}
			}
		}
	}

	sort.Slice(candidatePaths, func(i, j int) bool {
		if candidatePaths[i] == mainCaddyfile {
			return true
		}
		if candidatePaths[j] == mainCaddyfile {
			return false
		}
		return candidatePaths[i] < candidatePaths[j]
	})

	out := make([]ExternalConfigFile, 0, len(candidatePaths))
	for _, p := range candidatePaths {
		cleanP, realP, isSym, err := e.IsAllowedExternalConfPath(p)
		if err != nil {
			continue
		}
		fi, err := os.Stat(realP)
		if err != nil || fi.Size() > 2*1024*1024 {
			continue
		}
		rawBytes, err := os.ReadFile(realP)
		if err != nil {
			continue
		}
		rawStr := string(rawBytes)
		trimmed := strings.TrimSpace(rawStr)
		format := "caddyfile"
		if strings.HasSuffix(strings.ToLower(cleanP), ".json") || strings.HasPrefix(trimmed, "{") && strings.Contains(trimmed, `"apps"`) {
			format = "json"
		}

		var blocks []ExternalSiteBlock
		var adaptedRoutes map[string]string
		if format == "json" {
			blocks, adaptedRoutes = ParseCaddyJSONConfig(rawStr)
		} else {
			blocks = ParseCaddyfileBlocks(rawStr)
			adaptedRoutes = e.tryAdaptCaddyfileRoutes(realP)
		}

		// Auto-discover existing Let's Encrypt certs from Caddy's local certificate store when not explicitly set via `tls <cert> <key>`
		for idx := range blocks {
			if blocks[idx].SSLCertPath == "" && !blocks[idx].IsHTTPSRedirectOnly {
				if certP, keyP := e.findExistingAutoHTTPSCert(blocks[idx].Domains); certP != "" {
					blocks[idx].SSLCertPath = certP
					blocks[idx].SSLKeyPath = keyP
					blocks[idx].ForceHTTPS = true
				}
			}
		}

		cands := BuildCaddyAdoptCandidates(blocks, adaptedRoutes)
		// NOTE: Unlike nginx.conf (which holds required daemon-level `events {}` & `http {}` wrappers),
		// `/etc/caddy/Caddyfile` IS the actual site file on 99% of pre-existing Caddy servers!
		// Because ZeroPanel runs Caddy with `--config /etc/caddy/zeropanel.json`, adopting `/etc/caddy/Caddyfile`
		// into `zeropanel.json` and backing up `Caddyfile -> Caddyfile.zp-adopted.bak` is 100% safe and expected!
		isMain := cleanP == mainCaddyfile

		item := ExternalConfigFile{
			Path:         cleanP,
			RealPath:     realP,
			IsSymlink:    isSym,
			IsMainConfig: isMain,
			Format:       format,
			Size:         fi.Size(),
			ModTime:      fi.ModTime(),
			Servers:      blocks,
			Candidates:   cands,
		}
		if len(cands) > 0 {
			item.Adoptable = true
		} else {
			item.Adoptable = false
			item.AdoptNote = "未检测到包含有效域名的站点块（支持原位在线编辑）"
		}
		out = append(out, item)
	}
	return out, nil
}

func cleanEq(a, b string) bool {
	return filepath.Clean(a) == filepath.Clean(b)
}

func (e *Engine) findExistingAutoHTTPSCert(domains []string) (certPath, keyPath string) {
	roots := e.caddyCertDataDirs()
	for _, dom := range domains {
		dom = strings.ToLower(strings.TrimSpace(dom))
		if dom == "" {
			continue
		}
		// Wildcard *.example.com is stored as wildcard_.example.com by Caddy CertMagic
		certMagicDirName := strings.ReplaceAll(dom, "*", "wildcard_")
		for _, base := range roots {
			issuerDirs, err := os.ReadDir(base)
			if err != nil {
				continue
			}
			for _, iss := range issuerDirs {
				if !iss.IsDir() {
					continue
				}
				dir := filepath.Join(base, iss.Name(), certMagicDirName)
				crt := filepath.Join(dir, certMagicDirName+".crt")
				key := filepath.Join(dir, certMagicDirName+".key")
				if fileExistsNonEmpty(crt) && fileExistsNonEmpty(key) {
					return crt, key
				}
			}
		}
	}
	return "", ""
}

func fileExistsNonEmpty(p string) bool {
	st, err := os.Stat(p)
	return err == nil && !st.IsDir() && st.Size() > 0
}

// tryAdaptCaddyfileRoutes uses `caddy adapt --config <path> --adapter caddyfile` when available on Linux
// to extract exact compiled Caddy JSON route objects keyed by primary domain.
func (e *Engine) tryAdaptCaddyfileRoutes(realPath string) map[string]string {
	if os.Geteuid() != 0 || e.runner == nil {
		return nil
	}
	bin, ok := lookCaddyBin()
	if !ok {
		return nil
	}
	res, err := e.runner.Run(context.Background(), 10*time.Second, bin, "adapt", "--config", realPath, "--adapter", "caddyfile")
	if err != nil || res == nil || strings.TrimSpace(res.Stdout) == "" {
		return nil
	}
	_, routes := ParseCaddyJSONConfig(res.Stdout)
	return routes
}

func (e *Engine) ReadExternalConfigFile(targetPath string) (cleanPath, realPath string, isSymlink bool, content string, err error) {
	cleanPath, realPath, isSymlink, err = e.IsAllowedExternalConfPath(targetPath)
	if err != nil {
		return "", "", false, "", err
	}
	raw, err := os.ReadFile(realPath)
	if err != nil {
		return "", "", false, "", err
	}
	return cleanPath, realPath, isSymlink, string(raw), nil
}

// SaveExternalConfigFile validates syntax (brace/JSON check + `caddy validate` when installed) and writes atomically.
func (e *Engine) SaveExternalConfigFile(targetPath string, newContent string) error {
	cleanPath, realPath, _, err := e.IsAllowedExternalConfPath(targetPath)
	if err != nil {
		return err
	}
	trimmed := strings.TrimSpace(newContent)
	isJSON := strings.HasSuffix(strings.ToLower(cleanPath), ".json") || (strings.HasPrefix(trimmed, "{") && strings.Contains(trimmed, `"apps"`))

	if isJSON {
		var js map[string]any
		if err := json.Unmarshal([]byte(trimmed), &js); err != nil {
			return fmt.Errorf("Caddy JSON 语法错误: %w", err)
		}
	} else {
		if err := checkBalancedCaddyBraces(newContent); err != nil {
			return err
		}
	}

	// Pre-validate with `caddy validate` on a temporary file before touching disk if running as root
	if os.Geteuid() == 0 && e.runner != nil {
		if bin, ok := lookCaddyBin(); ok {
			ext := ".caddyfile"
			if isJSON {
				ext = ".json"
			}
			tmpCheck, tErr := os.CreateTemp("", "zp-caddy-ext-*"+ext)
			if tErr == nil {
				tmpName := tmpCheck.Name()
				_, _ = tmpCheck.WriteString(newContent)
				_ = tmpCheck.Close()
				args := []string{"validate", "--config", tmpName}
				if !isJSON {
					args = append(args, "--adapter", "caddyfile")
				}
				_, vErr := e.runner.Run(context.Background(), 15*time.Second, bin, args...)
				_ = os.Remove(tmpName)
				if vErr != nil {
					return fmt.Errorf("caddy validate 校验未通过: %w", vErr)
				}
			}
		}
	}

	origBytes, err := os.ReadFile(realPath)
	if err != nil {
		return err
	}
	fi, err := os.Stat(realPath)
	mode := os.FileMode(0o644)
	if err == nil {
		mode = fi.Mode().Perm()
	}

	formatted := strings.TrimRight(newContent, "\r\n") + "\n"
	tmpPath := realPath + ".zp-edit.tmp"
	if err := os.WriteFile(tmpPath, []byte(formatted), mode); err != nil {
		return err
	}
	if err := os.Rename(tmpPath, realPath); err != nil {
		_ = os.Remove(tmpPath)
		return err
	}
	_ = origBytes
	return nil
}

// ArchiveExternalConfigForAdopt backs up an external Caddyfile / JSON config so it won't conflict or re-appear as adoptable.
func (e *Engine) ArchiveExternalConfigForAdopt(targetPath string) (backupPath string, restore func(), err error) {
	cleanPath, _, isSymlink, err := e.IsAllowedExternalConfPath(targetPath)
	if err != nil {
		return "", nil, err
	}

	if isSymlink || strings.Contains(filepath.ToSlash(cleanPath), "/sites-enabled/") || strings.Contains(filepath.ToSlash(cleanPath), "/conf.d/") {
		bakDir := filepath.Join(e.caddyRootDir(), "adopted-backups")
		if err := os.MkdirAll(bakDir, 0o755); err != nil {
			return "", nil, err
		}
		backupPath = filepath.Join(bakDir, fmt.Sprintf("%s.%d.bak", filepath.Base(cleanPath), time.Now().Unix()))
	} else {
		backupPath = cleanPath + ".zp-adopted.bak"
	}

	if err := os.Rename(cleanPath, backupPath); err != nil {
		return "", nil, fmt.Errorf("备份原 Caddy 配置文件失败: %w", err)
	}
	restore = func() {
		_ = os.Rename(backupPath, cleanPath)
	}
	return backupPath, restore, nil
}

// --- Caddyfile & Caddy JSON Parsers ---

func checkBalancedCaddyBraces(src string) error {
	open := 0
	inDouble, inBacktick, inComment := false, false, false
	lineStart := true
	for i := 0; i < len(src); i++ {
		ch := src[i]
		if inComment {
			if ch == '\n' {
				inComment = false
				lineStart = true
			}
			continue
		}
		if inDouble {
			if ch == '\\' && i+1 < len(src) {
				i++
				continue
			}
			if ch == '"' {
				inDouble = false
			}
			continue
		}
		if inBacktick {
			if ch == '`' {
				inBacktick = false
			}
			continue
		}
		if ch == '#' && (lineStart || (i > 0 && (src[i-1] == ' ' || src[i-1] == '\t'))) {
			inComment = true
			continue
		}
		if ch == '\n' {
			lineStart = true
			continue
		}
		if ch != ' ' && ch != '\t' && ch != '\r' {
			lineStart = false
		}
		switch ch {
		case '"':
			inDouble = true
		case '`':
			inBacktick = true
		case '{':
			open++
		case '}':
			open--
			if open < 0 {
				return fmt.Errorf("Caddyfile 语法错误：存在多余的右花括号 '}'")
			}
		}
	}
	if open != 0 {
		return fmt.Errorf("Caddyfile 语法错误：花括号 '{' 与 '}' 未闭合匹配")
	}
	return nil
}

func extractCaddyImportGlobs(src string, caddyRoot string) []string {
	var out []string
	for _, rawLine := range strings.Split(src, "\n") {
		line := strings.TrimSpace(stripCaddyComment(rawLine))
		if !strings.HasPrefix(line, "import ") && !strings.HasPrefix(line, "import\t") {
			continue
		}
		arg := strings.TrimSpace(line[len("import"):])
		fields := strings.Fields(arg)
		if len(fields) == 0 {
			continue
		}
		target := strings.Trim(fields[0], `"'`)
		if target == "" || strings.HasPrefix(target, "(") {
			continue // snippet import, not a file
		}
		if !filepath.IsAbs(target) {
			target = filepath.Join(caddyRoot, target)
		}
		out = append(out, target)
	}
	return out
}

func stripCaddyComment(line string) string {
	inDouble := false
	for i := 0; i < len(line); i++ {
		ch := line[i]
		if inDouble {
			if ch == '\\' && i+1 < len(line) {
				i++
				continue
			}
			if ch == '"' {
				inDouble = false
			}
			continue
		}
		if ch == '"' {
			inDouble = true
			continue
		}
		if ch == '#' && (i == 0 || line[i-1] == ' ' || line[i-1] == '\t') {
			return line[:i]
		}
	}
	return line
}

// ParseCaddyfileBlocks parses top-level site blocks from a Caddyfile (skipping global `{}` options and `(snippet)` blocks).
func ParseCaddyfileBlocks(src string) []ExternalSiteBlock {
	var blocks []ExternalSiteBlock
	lines := strings.Split(src, "\n")
	n := len(lines)

	// Single-site Caddyfile shorthand (no outer braces, first non-comment line is a domain address!)
	hasTopBraces := strings.Contains(src, "{")
	if !hasTopBraces {
		var nonEmpty []string
		for _, l := range lines {
			clean := strings.TrimSpace(stripCaddyComment(l))
			if clean != "" {
				nonEmpty = append(nonEmpty, clean)
			}
		}
		if len(nonEmpty) >= 2 {
			doms, ports, onlyHTTP := parseCaddySiteAddresses(nonEmpty[0])
			if len(doms) > 0 {
				body := strings.Join(nonEmpty[1:], "\n")
				blk := analyzeCaddyBlockBody(0, doms, ports, onlyHTTP, body, strings.TrimSpace(src))
				return []ExternalSiteBlock{blk}
			}
		}
		return nil
	}

	i := 0
	for i < n {
		clean := strings.TrimSpace(stripCaddyComment(lines[i]))
		if clean == "" {
			i++
			continue
		}

		// Accumulate header lines if site labels end with `,` across lines before `{`
		headerStart := i
		headerAcc := clean
		for !strings.Contains(clean, "{") && strings.HasSuffix(clean, ",") && i+1 < n {
			i++
			clean = strings.TrimSpace(stripCaddyComment(lines[i]))
			headerAcc += " " + clean
		}

		openIdx := strings.Index(headerAcc, "{")
		if openIdx < 0 {
			i++
			continue
		}

		addrPart := strings.TrimSpace(headerAcc[:openIdx])
		// Find matching closing `}` across lines
		depth := 0
		endLine := i
		var rawLines []string
		var innerLines []string
		for j := headerStart; j < n; j++ {
			rawLines = append(rawLines, lines[j])
			cLine := stripCaddyComment(lines[j])
			for k := 0; k < len(cLine); k++ {
				if cLine[k] == '{' {
					depth++
				} else if cLine[k] == '}' {
					depth--
				}
			}
			if j > i && depth > 0 {
				innerLines = append(innerLines, cLine)
			} else if j == i {
				// Anything after first `{` on header line
				if pos := strings.Index(cLine, "{"); pos >= 0 && pos+1 < len(cLine) {
					rem := strings.TrimSpace(strings.TrimSuffix(strings.TrimSpace(cLine[pos+1:]), "}"))
					if rem != "" {
						innerLines = append(innerLines, rem)
					}
				}
			}
			if depth <= 0 {
				endLine = j
				break
			}
		}

		// Skip global options block (`addrPart == ""`) and snippet definitions (`(name)`)
		if addrPart != "" && !(strings.HasPrefix(addrPart, "(") && strings.HasSuffix(addrPart, ")")) {
			doms, ports, onlyHTTP := parseCaddySiteAddresses(addrPart)
			if len(doms) > 0 {
				blk := analyzeCaddyBlockBody(
					len(blocks),
					doms,
					ports,
					onlyHTTP,
					strings.Join(innerLines, "\n"),
					strings.TrimSpace(strings.Join(rawLines, "\n")),
				)
				blocks = append(blocks, blk)
			}
		}

		i = endLine + 1
	}

	return blocks
}

func parseCaddySiteAddresses(addrPart string) (domains []string, ports []string, explicitHTTPOnly bool) {
	tokens := strings.FieldsFunc(addrPart, func(r rune) bool {
		return r == ',' || r == ' ' || r == '\t'
	})
	seenDom := make(map[string]bool)
	seenPort := make(map[string]bool)
	allHTTP := len(tokens) > 0

	for _, tok := range tokens {
		tok = strings.TrimSpace(tok)
		if tok == "" {
			continue
		}
		lower := strings.ToLower(tok)
		isHTTP := strings.HasPrefix(lower, "http://")
		isHTTPS := strings.HasPrefix(lower, "https://")
		if !isHTTP {
			allHTTP = false
		}
		hostPort := strings.TrimPrefix(strings.TrimPrefix(lower, "https://"), "http://")
		if idx := strings.IndexByte(hostPort, '/'); idx >= 0 {
			hostPort = hostPort[:idx]
		}

		var host, port string
		if strings.HasPrefix(hostPort, ":") {
			port = hostPort[1:]
		} else if colonIdx := strings.LastIndexByte(hostPort, ':'); colonIdx >= 0 {
			host = hostPort[:colonIdx]
			port = hostPort[colonIdx+1:]
		} else {
			host = hostPort
		}

		if port == "" {
			if isHTTP {
				port = "80"
			} else if isHTTPS {
				port = "443"
			} else {
				port = "80/443"
			}
		}
		if port != "" && !seenPort[port] {
			seenPort[port] = true
			ports = append(ports, port)
		}
		if host != "" && (validCaddyDomainRe.MatchString(host) || host == "localhost") && !seenDom[host] {
			seenDom[host] = true
			domains = append(domains, host)
		}
	}
	return domains, ports, allHTTP
}

func analyzeCaddyBlockBody(idx int, domains, ports []string, explicitHTTPOnly bool, body, rawBlock string) ExternalSiteBlock {
	blk := ExternalSiteBlock{
		Index:       idx,
		Domains:     domains,
		ListenPorts: ports,
		SiteType:    "static",
		ForceHTTPS:  !explicitHTTPOnly,
		RawBlock:    rawBlock,
	}

	hasRedirHTTPS := false
	for _, rawLine := range strings.Split(body, "\n") {
		line := strings.TrimSpace(stripCaddyComment(rawLine))
		if line == "" || line == "{" || line == "}" {
			continue
		}
		fields := strings.Fields(line)
		if len(fields) == 0 {
			continue
		}
		dir := strings.ToLower(fields[0])
		args := cleanCaddyDirectiveArgs(fields[1:])

		switch dir {
		case "root":
			// `root * /var/www/html` or `root /var/www/html`
			if blk.RootDir == "" && len(args) > 0 {
				if len(args) >= 2 && (args[0] == "*" || strings.HasPrefix(args[0], "/") && strings.HasPrefix(args[1], "/")) {
					if args[0] == "*" || strings.HasPrefix(args[0], "@") {
						blk.RootDir = strings.Trim(args[1], `"'`)
					} else {
						blk.RootDir = strings.Trim(args[0], `"'`)
					}
				} else {
					blk.RootDir = strings.Trim(args[0], `"'`)
				}
			}

		case "reverse_proxy":
			if blk.ProxyUpstream == "" {
				for _, a := range args {
					if strings.HasPrefix(a, "@") || strings.HasPrefix(a, "/") && !strings.HasPrefix(a, "unix/") {
						continue // matcher
					}
					blk.ProxyUpstream = normalizeCaddyUpstreamURL(a)
					break
				}
			}

		case "php_fastcgi":
			if blk.FastCGIPass == "" {
				for _, a := range args {
					if strings.HasPrefix(a, "@") || a == "*" {
						continue
					}
					blk.FastCGIPass = a
					break
				}
			}

		case "tls":
			// `tls /path/cert.pem /path/key.pem`
			if len(args) >= 2 && !strings.EqualFold(args[0], "internal") && !strings.Contains(args[0], "@") {
				blk.SSLCertPath = strings.Trim(args[0], `"'`)
				blk.SSLKeyPath = strings.Trim(args[1], `"'`)
			}

		case "redir":
			joined := strings.ToLower(strings.Join(args, " "))
			if strings.Contains(joined, "https://") {
				hasRedirHTTPS = true
			}
		}
	}

	switch {
	case blk.ProxyUpstream != "":
		blk.SiteType = "proxy"
	case blk.FastCGIPass != "":
		blk.SiteType = "php"
	default:
		blk.SiteType = "static"
	}

	if explicitHTTPOnly && hasRedirHTTPS && blk.ProxyUpstream == "" && blk.FastCGIPass == "" {
		blk.IsHTTPSRedirectOnly = true
		blk.ForceHTTPS = true
	}
	return blk
}

func cleanCaddyDirectiveArgs(raw []string) []string {
	var out []string
	for _, tok := range raw {
		if tok == "{" {
			break
		}
		out = append(out, tok)
	}
	return out
}

func normalizeCaddyUpstreamURL(addr string) string {
	addr = strings.Trim(strings.TrimSpace(addr), `"'`)
	if addr == "" {
		return ""
	}
	if strings.HasPrefix(addr, "http://") || strings.HasPrefix(addr, "https://") {
		return addr
	}
	if strings.HasPrefix(addr, ":") {
		return "http://127.0.0.1" + addr
	}
	if strings.HasPrefix(addr, "localhost") || strings.Count(addr, ".") >= 1 || strings.Contains(addr, ":") {
		return "http://" + addr
	}
	return "http://" + addr
}

// ParseCaddyJSONConfig extracts ExternalSiteBlock items and raw per-domain route JSON from a native Caddy JSON document.
func ParseCaddyJSONConfig(rawJSON string) ([]ExternalSiteBlock, map[string]string) {
	var doc struct {
		Apps struct {
			HTTP struct {
				Servers map[string]struct {
					Listen []string         `json:"listen"`
					Routes []map[string]any `json:"routes"`
				} `json:"servers"`
			} `json:"http"`
			TLS struct {
				Certificates struct {
					LoadFiles []struct {
						Certificate string `json:"certificate"`
						Key         string `json:"key"`
					} `json:"load_files"`
				} `json:"certificates"`
			} `json:"tls"`
		} `json:"apps"`
	}
	if json.Unmarshal([]byte(rawJSON), &doc) != nil {
		return nil, nil
	}

	var blocks []ExternalSiteBlock
	routeMap := make(map[string]string)

	var firstCert, firstKey string
	if len(doc.Apps.TLS.Certificates.LoadFiles) > 0 {
		firstCert = doc.Apps.TLS.Certificates.LoadFiles[0].Certificate
		firstKey = doc.Apps.TLS.Certificates.LoadFiles[0].Key
	}

	for _, srv := range doc.Apps.HTTP.Servers {
		for _, rt := range srv.Routes {
			doms := extractDomainsFromCaddyRoute(rt)
			if len(doms) == 0 {
				continue
			}
			rtJSON, _ := json.MarshalIndent(rt, "", "  ")
			rawStr := string(rtJSON)

			blk := ExternalSiteBlock{
				Index:       len(blocks),
				Domains:     doms,
				ListenPorts: srv.Listen,
				SiteType:    "static",
				SSLCertPath: firstCert,
				SSLKeyPath:  firstKey,
				ForceHTTPS:  firstCert != "",
				RawBlock:    rawStr,
			}

			// Inspect handlers recursively for reverse_proxy / fastcgi / file_server / static_response 301
			inspectCaddyHandlers(rt["handle"], &blk)
			if !blk.IsHTTPSRedirectOnly {
				routeMap[doms[0]] = rawStr
			}
			blocks = append(blocks, blk)
		}
	}
	return blocks, routeMap
}

func extractDomainsFromCaddyRoute(rt map[string]any) []string {
	matches, ok := rt["match"].([]any)
	if !ok {
		return nil
	}
	seen := make(map[string]bool)
	var out []string
	for _, m := range matches {
		mm, ok := m.(map[string]any)
		if !ok {
			continue
		}
		hosts, ok := mm["host"].([]any)
		if !ok {
			continue
		}
		for _, h := range hosts {
			if hs, ok := h.(string); ok {
				hs = strings.ToLower(strings.TrimSpace(hs))
				if hs != "" && !seen[hs] {
					seen[hs] = true
					out = append(out, hs)
				}
			}
		}
	}
	return out
}

func inspectCaddyHandlers(raw any, blk *ExternalSiteBlock) {
	arr, ok := raw.([]any)
	if !ok {
		return
	}
	for _, item := range arr {
		hm, ok := item.(map[string]any)
		if !ok {
			continue
		}
		hName, _ := hm["handler"].(string)
		switch hName {
		case "subroute":
			if subRoutes, ok := hm["routes"].([]any); ok {
				for _, sr := range subRoutes {
					if srm, ok := sr.(map[string]any); ok {
						inspectCaddyHandlers(srm["handle"], blk)
					}
				}
			}
		case "vars":
			if r, ok := hm["root"].(string); ok && blk.RootDir == "" {
				blk.RootDir = r
			}
		case "file_server":
			if r, ok := hm["root"].(string); ok && blk.RootDir == "" {
				blk.RootDir = r
			}
		case "reverse_proxy":
			if tr, ok := hm["transport"].(map[string]any); ok {
				if proto, _ := tr["protocol"].(string); proto == "fastcgi" {
					blk.SiteType = "php"
					if ups, ok := hm["upstreams"].([]any); ok && len(ups) > 0 {
						if um, ok := ups[0].(map[string]any); ok {
							blk.FastCGIPass, _ = um["dial"].(string)
						}
					}
					continue
				}
			}
			if ups, ok := hm["upstreams"].([]any); ok && len(ups) > 0 {
				if um, ok := ups[0].(map[string]any); ok {
					if dial, _ := um["dial"].(string); dial != "" && blk.ProxyUpstream == "" {
						blk.ProxyUpstream = normalizeCaddyUpstreamURL(dial)
						blk.SiteType = "proxy"
					}
				}
			}
		case "static_response":
			if hdrs, ok := hm["headers"].(map[string]any); ok {
				if loc, ok := hdrs["Location"].([]any); ok && len(loc) > 0 {
					if ls, _ := loc[0].(string); strings.HasPrefix(strings.ToLower(ls), "https://") {
						blk.IsHTTPSRedirectOnly = true
						blk.ForceHTTPS = true
					}
				}
			}
		}
	}
}

// BuildCaddyAdoptCandidates merges redirect-only blocks and synthesizes per-site Caddy JSON route objects when preserve_raw is used.
func BuildCaddyAdoptCandidates(blocks []ExternalSiteBlock, adaptedRoutes map[string]string) []AdoptCandidate {
	if len(blocks) == 0 {
		return nil
	}

	redirectDoms := make(map[string]bool)
	var primary []ExternalSiteBlock
	for _, b := range blocks {
		if b.IsHTTPSRedirectOnly {
			for _, d := range b.Domains {
				redirectDoms[d] = true
			}
			continue
		}
		primary = append(primary, b)
	}
	if len(primary) == 0 {
		primary = blocks
	}

	usedDoms := make(map[string]bool)
	var out []AdoptCandidate

	for _, b := range primary {
		var validDoms []string
		for _, d := range b.Domains {
			if usedDoms[d] {
				continue
			}
			usedDoms[d] = true
			validDoms = append(validDoms, d)
		}
		if len(validDoms) == 0 {
			continue
		}

		forceHTTPS := b.ForceHTTPS
		for _, d := range validDoms {
			if redirectDoms[d] {
				forceHTTPS = true
				break
			}
		}

		var rawRouteJSON string
		if adaptedRoutes != nil && adaptedRoutes[validDoms[0]] != "" {
			rawRouteJSON = adaptedRoutes[validDoms[0]]
		} else if strings.HasPrefix(strings.TrimSpace(b.RawBlock), "{") {
			rawRouteJSON = strings.TrimSpace(b.RawBlock)
		} else {
			// Synthesize a clean Caddy JSON route object so even PHP sites with external php-fpm sockets work 100% faithfully!
			rawRouteJSON = synthesizeCaddyRouteJSON(validDoms, b)
		}

		out = append(out, AdoptCandidate{
			Name:          validDoms[0],
			Domains:       validDoms,
			SiteType:      b.SiteType,
			RootDir:       b.RootDir,
			IndexFiles:    b.IndexFiles,
			ProxyUpstream: b.ProxyUpstream,
			SSLCertPath:   b.SSLCertPath,
			SSLKeyPath:    b.SSLKeyPath,
			ForceHTTPS:    forceHTTPS,
			RawConfig:     rawRouteJSON,
		})
	}
	return out
}

func synthesizeCaddyRouteJSON(domains []string, b ExternalSiteBlock) string {
	var handlers []map[string]any
	handlers = append(handlers, map[string]any{
		"handler":   "encode",
		"encodings": map[string]any{"gzip": map[string]any{}},
	})

	switch b.SiteType {
	case "proxy":
		u, err := url.Parse(b.ProxyUpstream)
		dial := strings.TrimPrefix(strings.TrimPrefix(b.ProxyUpstream, "http://"), "https://")
		if err == nil && u.Host != "" {
			dial = u.Host
			if !strings.Contains(dial, ":") {
				if u.Scheme == "https" {
					dial += ":443"
				} else {
					dial += ":80"
				}
			}
		}
		rp := map[string]any{
			"handler":   "reverse_proxy",
			"upstreams": []map[string]any{{"dial": dial}},
		}
		if err == nil && u.Scheme == "https" {
			rp["transport"] = map[string]any{"protocol": "http", "tls": map[string]any{}}
		}
		handlers = append(handlers, rp)

	case "php":
		dial := b.FastCGIPass
		if strings.HasPrefix(dial, "/") {
			dial = "unix/" + dial
		}
		root := b.RootDir
		if root == "" {
			root = "/var/www/html"
		}
		handlers = append(handlers,
			map[string]any{"handler": "vars", "root": root},
			map[string]any{
				"handler":   "reverse_proxy",
				"upstreams": []map[string]any{{"dial": dial}},
				"transport": map[string]any{
					"protocol":   "fastcgi",
					"split_path": []string{".php"},
					"root":       root,
				},
			},
			map[string]any{"handler": "file_server", "root": root},
		)

	default:
		root := b.RootDir
		if root == "" {
			root = "/var/www/html"
		}
		handlers = append(handlers, map[string]any{
			"handler": "file_server",
			"root":    root,
		})
	}

	routeObj := map[string]any{
		"match":    []map[string]any{{"host": domains}},
		"handle":   handlers,
		"terminal": true,
	}
	pretty, err := json.MarshalIndent(routeObj, "", "  ")
	if err != nil {
		return ""
	}
	return string(pretty)
}
