package nginx

import (
	"fmt"
	"regexp"
	"strings"

	"github.com/NotPeppa/ZeroPanel/internal/store"
)

var (
	reSSLCertLine    = regexp.MustCompile(`^(\s*)ssl_certificate\s+([^;]+);(.*)$`)
	reSSLKeyLine     = regexp.MustCompile(`^(\s*)ssl_certificate_key\s+([^;]+);(.*)$`)
	reListen443SSL   = regexp.MustCompile(`^\s*listen\s+[^;]*\b443\b[^;]*\bssl\b[^;]*;`)
	reListen443Any   = regexp.MustCompile(`^\s*listen\s+[^;]*\b443\b[^;]*;`)
	reListenAny      = regexp.MustCompile(`^\s*listen\s+[^;]+;`)
	reServerOpenLine = regexp.MustCompile(`^(\s*)server\s*\{`)
	reHTTP2Line      = regexp.MustCompile(`^\s*http2\s+on\s*;`)
)

// RawConfigHasCertPaths reports whether raw Nginx config already points ssl_certificate
// and ssl_certificate_key at the exact certPath and keyPath.
func RawConfigHasCertPaths(raw, certPath, keyPath string) bool {
	if strings.TrimSpace(raw) == "" || certPath == "" || keyPath == "" {
		return false
	}
	foundCert := false
	foundKey := false
	for _, line := range strings.Split(raw, "\n") {
		trimmed := strings.TrimSpace(line)
		if trimmed == "" || strings.HasPrefix(trimmed, "#") {
			continue
		}
		if m := reSSLCertLine.FindStringSubmatch(line); m != nil {
			val := strings.Trim(strings.TrimSpace(m[2]), `"'`)
			if val != certPath {
				return false
			}
			foundCert = true
		} else if m := reSSLKeyLine.FindStringSubmatch(line); m != nil {
			val := strings.Trim(strings.TrimSpace(m[2]), `"'`)
			if val != keyPath {
				return false
			}
			foundKey = true
		}
	}
	return foundCert && foundKey
}

// RewriteRawConfigSSL updates ssl_certificate and ssl_certificate_key directives in a raw Nginx
// site config while preserving custom locations, formatting, and comments.
// When cert is nil, SSL certificate directives and SSL-only 443 listeners are removed.
func RewriteRawConfigSSL(raw string, cert *store.Certificate, http2Enabled bool) string {
	if strings.TrimSpace(raw) == "" {
		return raw
	}
	hasCRLF := strings.Contains(raw, "\r\n")
	norm := strings.ReplaceAll(raw, "\r\n", "\n")
	lines := strings.Split(norm, "\n")

	if cert != nil && cert.CertPath != "" && cert.KeyPath != "" {
		out := rewriteRawConfigAttachCert(lines, cert.CertPath, cert.KeyPath, http2Enabled)
		res := strings.Join(out, "\n")
		if hasCRLF {
			res = strings.ReplaceAll(res, "\n", "\r\n")
		}
		return res
	}

	out := rewriteRawConfigDetachCert(lines)
	res := strings.Join(out, "\n")
	if hasCRLF {
		res = strings.ReplaceAll(res, "\n", "\r\n")
	}
	return res
}

func rewriteRawConfigAttachCert(lines []string, certPath, keyPath string, http2Enabled bool) []string {
	replacedCert := false
	replacedKey := false
	out := make([]string, 0, len(lines)+4)

	for _, line := range lines {
		trimmed := strings.TrimSpace(line)
		if strings.HasPrefix(trimmed, "#") {
			out = append(out, line)
			continue
		}
		if m := reSSLCertLine.FindStringSubmatch(line); m != nil {
			out = append(out, fmt.Sprintf("%sssl_certificate     %s;%s", m[1], certPath, m[3]))
			replacedCert = true
			continue
		}
		if m := reSSLKeyLine.FindStringSubmatch(line); m != nil {
			out = append(out, fmt.Sprintf("%sssl_certificate_key %s;%s", m[1], keyPath, m[3]))
			replacedKey = true
			continue
		}
		out = append(out, line)
	}

	if replacedCert && replacedKey {
		return out
	}

	// If only one directive was present, insert the missing counterpart right next to it.
	if replacedCert != replacedKey {
		patched := make([]string, 0, len(out)+1)
		inserted := false
		for _, line := range out {
			patched = append(patched, line)
			if !inserted && !strings.HasPrefix(strings.TrimSpace(line), "#") {
				if replacedCert && !replacedKey {
					if m := reSSLCertLine.FindStringSubmatch(line); m != nil {
						patched = append(patched, fmt.Sprintf("%sssl_certificate_key %s;", m[1], keyPath))
						inserted = true
					}
				} else if replacedKey && !replacedCert {
					if m := reSSLKeyLine.FindStringSubmatch(line); m != nil {
						patched = append(patched, fmt.Sprintf("%sssl_certificate     %s;", m[1], certPath))
						inserted = true
					}
				}
			}
		}
		return patched
	}

	// Neither directive existed yet (e.g. adopted HTTP-only raw config or detached multi-server config).
	// Pick the primary server block (skipping HTTP->HTTPS 301 redirect blocks) to inject 443 ssl + cert paths.
	blocks := findServerBlocks(out)
	if len(blocks) == 0 {
		return out
	}
	target := pickPrimarySSLServerBlock(out, blocks)

	hasListen443 := false
	hasHTTP2 := false
	for i := target.start; i <= target.end && i < len(out); i++ {
		trimmed := strings.TrimSpace(out[i])
		if strings.HasPrefix(trimmed, "#") {
			continue
		}
		if reListen443Any.MatchString(out[i]) {
			hasListen443 = true
		}
		if reHTTP2Line.MatchString(out[i]) {
			hasHTTP2 = true
		}
	}

	patched := make([]string, 0, len(out)+5)
	for i, line := range out {
		patched = append(patched, line)
		if i == target.start {
			indent := target.indent + "    "
			if !hasListen443 {
				patched = append(patched, indent+"listen 443 ssl;")
				if http2Enabled && !hasHTTP2 {
					patched = append(patched, indent+"http2 on;")
				}
			}
			patched = append(patched,
				fmt.Sprintf("%sssl_certificate     %s;", indent, certPath),
				fmt.Sprintf("%sssl_certificate_key %s;", indent, keyPath),
			)
		}
	}
	return patched
}

type serverBlockSpan struct {
	start  int
	end    int
	indent string
}

func findServerBlocks(lines []string) []serverBlockSpan {
	var blocks []serverBlockSpan
	inServer := false
	depth := 0
	var cur serverBlockSpan

	for i, line := range lines {
		trimmed := strings.TrimSpace(line)
		if strings.HasPrefix(trimmed, "#") {
			continue
		}
		if !inServer {
			if m := reServerOpenLine.FindStringSubmatch(line); m != nil {
				inServer = true
				cur = serverBlockSpan{start: i, end: i, indent: m[1]}
				depth = strings.Count(line, "{") - strings.Count(line, "}")
				if depth <= 0 {
					blocks = append(blocks, cur)
					inServer = false
				}
			}
			continue
		}
		depth += strings.Count(line, "{") - strings.Count(line, "}")
		if depth <= 0 {
			cur.end = i
			blocks = append(blocks, cur)
			inServer = false
		}
	}
	if inServer {
		cur.end = len(lines) - 1
		blocks = append(blocks, cur)
	}
	return blocks
}

func isRedirectOnlyServerBlock(lines []string, blk serverBlockSpan) bool {
	hasHTTPSRedirect := false
	hasBackendOrContent := false
	for i := blk.start; i <= blk.end && i < len(lines); i++ {
		trimmed := strings.TrimSpace(lines[i])
		if trimmed == "" || strings.HasPrefix(trimmed, "#") {
			continue
		}
		lower := strings.ToLower(trimmed)
		if strings.Contains(lower, "return 301 https://") || strings.Contains(lower, "return 308 https://") {
			hasHTTPSRedirect = true
		}
		if strings.HasPrefix(lower, "proxy_pass ") ||
			strings.HasPrefix(lower, "fastcgi_pass ") ||
			strings.HasPrefix(lower, "uwsgi_pass ") ||
			strings.HasPrefix(lower, "ssl_protocols ") ||
			strings.HasPrefix(lower, "http2 ") {
			hasBackendOrContent = true
		}
	}
	return hasHTTPSRedirect && !hasBackendOrContent
}

func pickPrimarySSLServerBlock(lines []string, blocks []serverBlockSpan) serverBlockSpan {
	for _, blk := range blocks {
		if !isRedirectOnlyServerBlock(lines, blk) {
			return blk
		}
	}
	return blocks[0]
}

func rewriteRawConfigDetachCert(lines []string) []string {
	out := make([]string, 0, len(lines))
	blocks := findServerBlocks(lines)

	// Track per-block whether a 443 ssl listen line was removed and whether any listen remains.
	blockOfLine := make([]int, len(lines))
	for i := range blockOfLine {
		blockOfLine[i] = -1
	}
	for bi, blk := range blocks {
		for i := blk.start; i <= blk.end && i < len(lines); i++ {
			blockOfLine[i] = bi
		}
	}

	removedSSLListen := make([]bool, len(blocks))
	hasAnyListen := make([]bool, len(blocks))
	keptBlockStart := make(map[int]int) // output line index -> block index

	for i, line := range lines {
		bi := blockOfLine[i]
		trimmed := strings.TrimSpace(line)
		if strings.HasPrefix(trimmed, "#") {
			out = append(out, line)
			continue
		}
		if reSSLCertLine.MatchString(line) || reSSLKeyLine.MatchString(line) {
			continue
		}
		if reListen443SSL.MatchString(line) {
			if bi >= 0 {
				removedSSLListen[bi] = true
			}
			continue
		}
		if reListenAny.MatchString(line) && bi >= 0 {
			hasAnyListen[bi] = true
		}
		if bi >= 0 && i == blocks[bi].start {
			keptBlockStart[len(out)] = bi
		}
		out = append(out, line)
	}

	needsListen80 := false
	for bi := range blocks {
		if removedSSLListen[bi] && !hasAnyListen[bi] {
			needsListen80 = true
			break
		}
	}
	if !needsListen80 {
		return out
	}

	patched := make([]string, 0, len(out)+len(blocks))
	for idx, line := range out {
		patched = append(patched, line)
		if bi, ok := keptBlockStart[idx]; ok && removedSSLListen[bi] && !hasAnyListen[bi] {
			patched = append(patched, blocks[bi].indent+"    listen 80;")
		}
	}
	return patched
}
