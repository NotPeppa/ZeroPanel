package nginx

import (
	"fmt"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"time"
)

type ExternalServerBlock struct {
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
	RawConfig     string   `json:"raw_config"`
}

type ExternalConfigFile struct {
	Path         string                `json:"path"`
	RealPath     string                `json:"real_path"`
	IsSymlink    bool                  `json:"is_symlink"`
	IsMainConfig bool                  `json:"is_main_config"`
	Size         int64                 `json:"size"`
	ModTime      time.Time             `json:"mod_time"`
	Servers      []ExternalServerBlock `json:"servers"`
	Candidates   []AdoptCandidate      `json:"candidates"`
	Adoptable    bool                  `json:"adoptable"`
	AdoptNote    string                `json:"adopt_note,omitempty"`
}

func (e *Engine) nginxRootDir() string {
	return filepath.Clean(filepath.Dir(e.mainConfig))
}

func (e *Engine) managedSitesDir() string {
	return filepath.Clean(filepath.Join(e.baseDir, "sites"))
}

func isIgnoredConfFilename(name string) bool {
	lower := strings.ToLower(name)
	if strings.HasPrefix(lower, ".") || strings.HasSuffix(lower, "~") {
		return true
	}
	for _, badSuffix := range []string{
		".bak", ".disabled", ".old", ".orig", ".dpkg-old", ".dpkg-dist", ".dpkg-new",
		".rpmnew", ".rpmsave", ".swp", ".tmp",
	} {
		if strings.HasSuffix(lower, badSuffix) {
			return true
		}
	}
	switch lower {
	case "mime.types", "fastcgi_params", "fastcgi.conf", "proxy_params",
		"scgi_params", "uwsgi_params", "koi-utf", "koi-win", "win-utf":
		return true
	}
	return false
}

// IsAllowedExternalConfPath strictly validates that targetPath is an unmanaged Nginx config file inside nginxRootDir.
func (e *Engine) IsAllowedExternalConfPath(targetPath string) (cleanPath string, realPath string, isSymlink bool, err error) {
	raw := strings.TrimSpace(targetPath)
	if raw == "" || strings.Contains(raw, "\x00") {
		return "", "", false, fmt.Errorf("无效配置文件路径")
	}
	cleanPath = filepath.Clean(raw)
	if !filepath.IsAbs(cleanPath) {
		return "", "", false, fmt.Errorf("必须使用绝对路径")
	}

	root := e.nginxRootDir()
	rootPrefix := root + string(os.PathSeparator)
	if cleanPath != e.mainConfig && !strings.HasPrefix(cleanPath, rootPrefix) {
		return "", "", false, fmt.Errorf("仅允许操作 %s 目录下的 Nginx 配置文件", root)
	}

	// Reject ZeroPanel's own managed directory
	managedBase := filepath.Clean(e.baseDir)
	if os.Geteuid() == 0 {
		if cleanPath == managedBase || strings.HasPrefix(cleanPath, managedBase+string(os.PathSeparator)) {
			return "", "", false, fmt.Errorf("该文件已由 ZeroPanel 托管，请直接在网站列表中管理")
		}
	} else {
		mSites := e.managedSitesDir()
		if cleanPath == mSites || strings.HasPrefix(cleanPath, mSites+string(os.PathSeparator)) {
			return "", "", false, fmt.Errorf("该文件已由 ZeroPanel 托管，请直接在网站列表中管理")
		}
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

// DiscoverExternalConfigs scans nginx.conf and active drop-in directories (conf.d, sites-enabled, http.d, etc.)
// for pre-existing unmanaged Nginx configurations.
func (e *Engine) DiscoverExternalConfigs() ([]ExternalConfigFile, error) {
	root := e.nginxRootDir()
	seenPaths := make(map[string]bool)
	var candidatePaths []string

	addFile := func(p string, allowAnyExt bool) {
		clean := filepath.Clean(p)
		if seenPaths[clean] {
			return
		}
		base := filepath.Base(clean)
		if clean != e.mainConfig {
			if isIgnoredConfFilename(base) {
				return
			}
			if !allowAnyExt && !strings.HasSuffix(strings.ToLower(base), ".conf") {
				return
			}
		}
		if _, _, _, err := e.IsAllowedExternalConfPath(clean); err != nil {
			return
		}
		seenPaths[clean] = true
		candidatePaths = append(candidatePaths, clean)
	}

	// 1. Main nginx.conf
	if _, err := os.Stat(e.mainConfig); err == nil {
		addFile(e.mainConfig, true)
	}

	// 2. Standard Nginx site config directories across Debian/Ubuntu, RHEL/Rocky/Alma, Alpine
	stdDirs := []struct {
		rel         string
		allowAnyExt bool
	}{
		{"conf.d", false},
		{"http.d", false},
		{"sites-enabled", true}, // Debian/Ubuntu sites-enabled symlinks often have no .conf suffix
		{"default.d", false},
	}
	for _, d := range stdDirs {
		dirPath := filepath.Join(root, d.rel)
		entries, err := os.ReadDir(dirPath)
		if err != nil {
			continue
		}
		for _, ent := range entries {
			if ent.IsDir() {
				continue
			}
			addFile(filepath.Join(dirPath, ent.Name()), d.allowAnyExt)
		}
	}

	// 3. Any custom `include <glob>;` directives inside main nginx.conf under /etc/nginx
	if mainRaw, err := os.ReadFile(e.mainConfig); err == nil {
		for _, pattern := range extractIncludeGlobs(string(mainRaw), root) {
			if strings.Contains(pattern, "modules-enabled") {
				continue
			}
			matches, gErr := filepath.Glob(pattern)
			if gErr != nil {
				continue
			}
			for _, m := range matches {
				addFile(m, true)
			}
		}
	}

	sort.Slice(candidatePaths, func(i, j int) bool {
		if candidatePaths[i] == e.mainConfig {
			return true
		}
		if candidatePaths[j] == e.mainConfig {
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
		servers := ParseServerBlocks(rawStr)
		isMain := cleanP == e.mainConfig
		candidates := BuildAdoptCandidates(rawStr, servers, isMain)

		item := ExternalConfigFile{
			Path:         cleanP,
			RealPath:     realP,
			IsSymlink:    isSym,
			IsMainConfig: isMain,
			Size:         fi.Size(),
			ModTime:      fi.ModTime(),
			Servers:      servers,
			Candidates:   candidates,
		}
		switch {
		case isMain:
			item.Adoptable = false
			if len(servers) > 0 {
				item.AdoptNote = "主配置文件 (nginx.conf) 支持原位在线编辑；不建议整文件重命名纳管"
			} else {
				item.AdoptNote = "Nginx 全局主配置文件（支持在线编辑与语法校验重载）"
			}
		case len(candidates) == 0:
			item.Adoptable = false
			item.AdoptNote = "未检测到包含有效域名的 server {} 站点块（支持原位在线编辑）"
		default:
			item.Adoptable = true
		}
		out = append(out, item)
	}
	return out, nil
}

// ReadExternalConfigFile reads an allowed unmanaged Nginx configuration file.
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

// SaveExternalConfigFile atomically updates an external Nginx config file in-place,
// runs `nginx -t` validation, reloads Nginx, and automatically restores the previous bytes on failure.
func (e *Engine) SaveExternalConfigFile(targetPath string, newContent string) error {
	_, realPath, _, err := e.IsAllowedExternalConfPath(targetPath)
	if err != nil {
		return err
	}
	if err := checkBalancedNginxBraces(newContent); err != nil {
		return err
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

	rollback := func() {
		_ = os.WriteFile(realPath, origBytes, mode)
	}

	if err := e.Validate(nil); err != nil {
		rollback()
		return fmt.Errorf("nginx -t 语法校验未通过，已自动还原原配置: %w", err)
	}
	if os.Geteuid() == 0 {
		if st, _ := e.Detect(); st.Installed {
			if err := e.Reload(); err != nil {
				rollback()
				_ = e.Reload()
				return fmt.Errorf("Nginx 热重载失败，已自动还原原配置: %w", err)
			}
		}
	}
	return nil
}

// ArchiveExternalConfigForAdopt moves or renames an external `.conf` (or symlink) to a `.zp-adopted.bak` backup
// so Nginx no longer includes the old file after ZeroPanel takes over the site. Returns a restore closure for rollback.
func (e *Engine) ArchiveExternalConfigForAdopt(targetPath string) (backupPath string, restore func(), err error) {
	cleanPath, _, isSymlink, err := e.IsAllowedExternalConfPath(targetPath)
	if err != nil {
		return "", nil, err
	}
	if cleanPath == e.mainConfig {
		return "", nil, fmt.Errorf("不能归档主配置文件 nginx.conf")
	}

	if isSymlink {
		// In sites-enabled/* (which often uses `include sites-enabled/*;` matching ALL filenames!),
		// renaming in-place to `.bak` inside sites-enabled would STILL be included by `sites-enabled/*`!
		// Moving the symlink into `<baseDir>/adopted-backups/` cleanly removes it from sites-enabled/* while keeping sites-available/* intact!
		bakDir := filepath.Join(e.baseDir, "adopted-backups")
		if err := os.MkdirAll(bakDir, 0o755); err != nil {
			return "", nil, err
		}
		backupPath = filepath.Join(bakDir, fmt.Sprintf("%s.%d.symlink.bak", filepath.Base(cleanPath), time.Now().Unix()))
	} else {
		// Wait: what if `nginx.conf` has `include /etc/nginx/sites-enabled/*;` and a regular file was placed in `sites-enabled/`?
		if strings.Contains(filepath.ToSlash(cleanPath), "/sites-enabled/") {
			bakDir := filepath.Join(e.baseDir, "adopted-backups")
			if err := os.MkdirAll(bakDir, 0o755); err != nil {
				return "", nil, err
			}
			backupPath = filepath.Join(bakDir, fmt.Sprintf("%s.%d.conf.bak", filepath.Base(cleanPath), time.Now().Unix()))
		} else {
			backupPath = cleanPath + ".zp-adopted.bak"
		}
	}

	if err := os.Rename(cleanPath, backupPath); err != nil {
		return "", nil, fmt.Errorf("备份原配置文件失败: %w", err)
	}
	restore = func() {
		_ = os.Rename(backupPath, cleanPath)
	}
	return backupPath, restore, nil
}

// --- Lexer & Parser Helpers ---

func checkBalancedNginxBraces(src string) error {
	open := 0
	inSingle, inDouble, inComment := false, false, false
	for i := 0; i < len(src); i++ {
		ch := src[i]
		if inComment {
			if ch == '\n' {
				inComment = false
			}
			continue
		}
		if inSingle {
			if ch == '\\' && i+1 < len(src) {
				i++
				continue
			}
			if ch == '\'' {
				inSingle = false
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
		switch ch {
		case '#':
			inComment = true
		case '\'':
			inSingle = true
		case '"':
			inDouble = true
		case '{':
			open++
		case '}':
			open--
			if open < 0 {
				return fmt.Errorf("Nginx 配置语法错误：存在多余的右花括号 '}'")
			}
		}
	}
	if open != 0 {
		return fmt.Errorf("Nginx 配置语法错误：花括号 '{' 与 '}' 数量不匹配")
	}
	return nil
}

func extractIncludeGlobs(mainConf string, nginxRoot string) []string {
	var globs []string
	for _, rawLine := range strings.Split(mainConf, "\n") {
		line := stripNginxLineComment(rawLine)
		line = strings.TrimSpace(line)
		if !strings.HasPrefix(line, "include ") && !strings.HasPrefix(line, "include\t") {
			continue
		}
		rest := strings.TrimSpace(strings.TrimSuffix(strings.TrimSpace(line[len("include"):]), ";"))
		rest = strings.Trim(rest, `"'`)
		if rest == "" {
			continue
		}
		if !filepath.IsAbs(rest) {
			rest = filepath.Join(nginxRoot, rest)
		}
		globs = append(globs, rest)
	}
	return globs
}

func stripNginxLineComment(line string) string {
	inSingle, inDouble := false, false
	for i := 0; i < len(line); i++ {
		ch := line[i]
		if inSingle {
			if ch == '\'' {
				inSingle = false
			}
			continue
		}
		if inDouble {
			if ch == '"' {
				inDouble = false
			}
			continue
		}
		if ch == '\'' {
			inSingle = true
		} else if ch == '"' {
			inDouble = true
		} else if ch == '#' {
			return line[:i]
		}
	}
	return line
}

// ParseServerBlocks extracts all `server { ... }` blocks from an Nginx configuration file.
func ParseServerBlocks(src string) []ExternalServerBlock {
	var blocks []ExternalServerBlock
	n := len(src)
	i := 0

	skipWSAndComments := func() {
		for i < n {
			if src[i] == ' ' || src[i] == '\t' || src[i] == '\r' || src[i] == '\n' {
				i++
				continue
			}
			if src[i] == '#' {
				for i < n && src[i] != '\n' {
					i++
				}
				continue
			}
			break
		}
	}

	for i < n {
		skipWSAndComments()
		if i >= n {
			break
		}
		if src[i] == '\'' || src[i] == '"' {
			quote := src[i]
			i++
			for i < n && src[i] != quote {
				if src[i] == '\\' && i+1 < n {
					i += 2
					continue
				}
				i++
			}
			if i < n {
				i++
			}
			continue
		}

		// Check identifier token
		if isIdentChar(src[i]) {
			wordStart := i
			for i < n && isIdentChar(src[i]) {
				i++
			}
			word := src[wordStart:i]
			afterWord := i
			skipWSAndComments()
			if word == "server" && i < n && src[i] == '{' {
				// Ensure this isn't `upstream foo { server 127.0.0.1:8080; }` — handled because `{` follows `server` directly!
				braceStart := i
				depth := 0
				inS, inD, inC := false, false, false
				j := braceStart
				for j < n {
					c := src[j]
					if inC {
						if c == '\n' {
							inC = false
						}
						j++
						continue
					}
					if inS {
						if c == '\\' && j+1 < n {
							j += 2
							continue
						}
						if c == '\'' {
							inS = false
						}
						j++
						continue
					}
					if inD {
						if c == '\\' && j+1 < n {
							j += 2
							continue
						}
						if c == '"' {
							inD = false
						}
						j++
						continue
					}
					switch c {
					case '#':
						inC = true
					case '\'':
						inS = true
					case '"':
						inD = true
					case '{':
						depth++
					case '}':
						depth--
						if depth == 0 {
							rawBlock := strings.TrimSpace(src[wordStart : j+1])
							inner := src[braceStart+1 : j]
							parsed := analyzeServerBlockInner(len(blocks), inner, rawBlock)
							blocks = append(blocks, parsed)
							i = j + 1
							goto nextToken
						}
					}
					j++
				}
			}
			i = afterWord
		}
		i++
	nextToken:
	}
	return blocks
}

func isIdentChar(b byte) bool {
	return (b >= 'a' && b <= 'z') || (b >= 'A' && b <= 'Z') || (b >= '0' && b <= '9') || b == '_' || b == '-'
}

func analyzeServerBlockInner(idx int, inner, rawBlock string) ExternalServerBlock {
	blk := ExternalServerBlock{
		Index:    idx,
		SiteType: "static",
		RawBlock: rawBlock,
	}

	var rawDomains []string
	hasSSL := false
	has301HTTPS := false

	// Split statements by `;`, `{`, `}` outside quotes & comments so inline `location / { proxy_pass ...; }` is parsed too!
	for _, stmt := range splitNginxStatements(inner) {
		fields := tokenizeNginxFields(stmt)
		if len(fields) < 2 {
			continue
		}
		dir := strings.ToLower(fields[0])
		args := fields[1:]

		switch dir {
		case "listen":
			val := strings.Join(args, " ")
			blk.ListenPorts = append(blk.ListenPorts, val)
			if strings.Contains(strings.ToLower(val), "ssl") || strings.Contains(val, "443") {
				hasSSL = true
			}
		case "server_name":
			for _, d := range args {
				d = strings.ToLower(strings.Trim(d, `"'`))
				if d != "" {
					rawDomains = append(rawDomains, d)
				}
			}
		case "root":
			if blk.RootDir == "" {
				blk.RootDir = strings.Trim(args[0], `"'`)
			}
		case "index":
			if blk.IndexFiles == "" {
				blk.IndexFiles = strings.Join(args, " ")
			}
		case "proxy_pass":
			if blk.ProxyUpstream == "" {
				blk.ProxyUpstream = strings.Trim(args[0], `"'`)
			}
		case "fastcgi_pass":
			if blk.FastCGIPass == "" {
				blk.FastCGIPass = strings.Trim(args[0], `"'`)
			}
		case "ssl_certificate":
			if blk.SSLCertPath == "" {
				blk.SSLCertPath = strings.Trim(args[0], `"'`)
			}
		case "ssl_certificate_key":
			if blk.SSLKeyPath == "" {
				blk.SSLKeyPath = strings.Trim(args[0], `"'`)
			}
		case "return":
			joined := strings.ToLower(strings.Join(args, " "))
			if (strings.HasPrefix(joined, "301 ") || strings.HasPrefix(joined, "302 ") || strings.HasPrefix(joined, "308 ")) &&
				strings.Contains(joined, "https://") {
				has301HTTPS = true
			}
		case "rewrite":
			joined := strings.ToLower(strings.Join(args, " "))
			if strings.Contains(joined, "https://") && (strings.Contains(joined, "permanent") || strings.Contains(joined, "redirect")) {
				has301HTTPS = true
			}
		}
	}

	// Deduplicate domains; drop catch-all "_" if real domains exist
	seenDom := make(map[string]bool)
	var realDoms, fallbackDoms []string
	for _, d := range rawDomains {
		if seenDom[d] {
			continue
		}
		seenDom[d] = true
		if d == "_" {
			fallbackDoms = append(fallbackDoms, d)
		} else if validDomainRe.MatchString(d) || d == "localhost" {
			realDoms = append(realDoms, d)
		}
	}
	if len(realDoms) > 0 {
		blk.Domains = realDoms
	} else {
		blk.Domains = fallbackDoms
	}

	switch {
	case blk.ProxyUpstream != "":
		blk.SiteType = "proxy"
	case blk.FastCGIPass != "":
		blk.SiteType = "php"
	default:
		blk.SiteType = "static"
	}

	if !hasSSL && blk.SSLCertPath == "" && has301HTTPS && blk.ProxyUpstream == "" && blk.FastCGIPass == "" {
		blk.IsHTTPSRedirectOnly = true
		blk.ForceHTTPS = true
	}
	return blk
}

func splitNginxStatements(s string) []string {
	var out []string
	var cur strings.Builder
	inS, inD, inC := false, false, false
	for i := 0; i < len(s); i++ {
		ch := s[i]
		if inC {
			if ch == '\n' {
				inC = false
			}
			continue
		}
		if inS {
			cur.WriteByte(ch)
			if ch == '\\' && i+1 < len(s) {
				i++
				cur.WriteByte(s[i])
				continue
			}
			if ch == '\'' {
				inS = false
			}
			continue
		}
		if inD {
			cur.WriteByte(ch)
			if ch == '\\' && i+1 < len(s) {
				i++
				cur.WriteByte(s[i])
				continue
			}
			if ch == '"' {
				inD = false
			}
			continue
		}
		switch ch {
		case '#':
			inC = true
		case '\'':
			inS = true
			cur.WriteByte(ch)
		case '"':
			inD = true
			cur.WriteByte(ch)
		case ';', '{', '}':
			trimmed := strings.TrimSpace(cur.String())
			if trimmed != "" {
				out = append(out, trimmed)
			}
			cur.Reset()
		default:
			cur.WriteByte(ch)
		}
	}
	if trimmed := strings.TrimSpace(cur.String()); trimmed != "" {
		out = append(out, trimmed)
	}
	return out
}

func tokenizeNginxFields(stmt string) []string {
	var fields []string
	var cur strings.Builder
	inS, inD := false, false
	for i := 0; i < len(stmt); i++ {
		ch := stmt[i]
		if inS {
			if ch == '\'' {
				inS = false
			} else {
				cur.WriteByte(ch)
			}
			continue
		}
		if inD {
			if ch == '"' {
				inD = false
			} else {
				cur.WriteByte(ch)
			}
			continue
		}
		if ch == '\'' {
			inS = true
			continue
		}
		if ch == '"' {
			inD = true
			continue
		}
		if ch == ' ' || ch == '\t' || ch == '\r' || ch == '\n' {
			if cur.Len() > 0 {
				fields = append(fields, cur.String())
				cur.Reset()
			}
			continue
		}
		cur.WriteByte(ch)
	}
	if cur.Len() > 0 {
		fields = append(fields, cur.String())
	}
	return fields
}

// BuildAdoptCandidates merges companion HTTP->HTTPS redirect blocks with their primary SSL server block
// and produces clean, conflict-free site candidates for ZeroPanel adoption.
func BuildAdoptCandidates(fullFileRaw string, blocks []ExternalServerBlock, isMainConfig bool) []AdoptCandidate {
	if isMainConfig || len(blocks) == 0 {
		return nil
	}

	redirectDomains := make(map[string]bool)
	var primaryBlocks []ExternalServerBlock
	for _, b := range blocks {
		if b.IsHTTPSRedirectOnly {
			for _, d := range b.Domains {
				redirectDomains[d] = true
			}
			continue
		}
		primaryBlocks = append(primaryBlocks, b)
	}

	// Edge case: file ONLY has redirect server blocks
	if len(primaryBlocks) == 0 {
		primaryBlocks = blocks
	}

	var candidates []AdoptCandidate
	usedDomains := make(map[string]bool)

	for _, b := range primaryBlocks {
		var validDoms []string
		for _, d := range b.Domains {
			if d == "_" || usedDomains[d] {
				continue
			}
			usedDomains[d] = true
			validDoms = append(validDoms, d)
		}
		if len(validDoms) == 0 {
			continue
		}

		forceHTTPS := b.ForceHTTPS
		for _, d := range validDoms {
			if redirectDomains[d] && b.SSLCertPath != "" {
				forceHTTPS = true
				break
			}
		}

		rawCfg := b.RawBlock
		// When the entire file represents this single logical site (e.g. upstream {} + 80 redirect + 443 server),
		// preserve the ENTIRE file verbatim so top-level `upstream` blocks and Certbot redirects stay 100% intact!
		if len(primaryBlocks) == 1 {
			rawCfg = strings.TrimSpace(fullFileRaw)
		}

		candidates = append(candidates, AdoptCandidate{
			Name:          validDoms[0],
			Domains:       validDoms,
			SiteType:      b.SiteType,
			RootDir:       b.RootDir,
			IndexFiles:    b.IndexFiles,
			ProxyUpstream: b.ProxyUpstream,
			SSLCertPath:   b.SSLCertPath,
			SSLKeyPath:    b.SSLKeyPath,
			ForceHTTPS:    forceHTTPS,
			RawConfig:     rawCfg,
		})
	}
	return candidates
}
