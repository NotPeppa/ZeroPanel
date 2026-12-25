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

	// Neither directive existed yet (e.g. adopted HTTP-only raw config now enabling HTTPS).
	// Inject listen 443 ssl + certificate directives into the first server block.
	hasListen443 := false
	hasHTTP2 := false
	for _, line := range out {
		trimmed := strings.TrimSpace(line)
		if strings.HasPrefix(trimmed, "#") {
			continue
		}
		if reListen443Any.MatchString(line) {
			hasListen443 = true
		}
		if reHTTP2Line.MatchString(line) {
			hasHTTP2 = true
		}
	}

	patched := make([]string, 0, len(out)+5)
	injected := false
	for _, line := range out {
		patched = append(patched, line)
		if !injected && !strings.HasPrefix(strings.TrimSpace(line), "#") {
			if m := reServerOpenLine.FindStringSubmatch(line); m != nil {
				indent := m[1] + "    "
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
				injected = true
			}
		}
	}
	return patched
}

func rewriteRawConfigDetachCert(lines []string) []string {
	out := make([]string, 0, len(lines))
	removedSSLListen := false
	hasAnyListen := false

	for _, line := range lines {
		trimmed := strings.TrimSpace(line)
		if strings.HasPrefix(trimmed, "#") {
			out = append(out, line)
			continue
		}
		if reSSLCertLine.MatchString(line) || reSSLKeyLine.MatchString(line) {
			continue
		}
		if reListen443SSL.MatchString(line) {
			removedSSLListen = true
			continue
		}
		if reListenAny.MatchString(line) {
			hasAnyListen = true
		}
		out = append(out, line)
	}

	if removedSSLListen && !hasAnyListen {
		patched := make([]string, 0, len(out)+1)
		injected := false
		for _, line := range out {
			patched = append(patched, line)
			if !injected && !strings.HasPrefix(strings.TrimSpace(line), "#") {
				if m := reServerOpenLine.FindStringSubmatch(line); m != nil {
					patched = append(patched, m[1]+"    listen 80;")
					injected = true
				}
			}
		}
		return patched
	}

	return out
}
