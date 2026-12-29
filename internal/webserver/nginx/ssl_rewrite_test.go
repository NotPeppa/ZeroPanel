package nginx

import (
	"strings"
	"testing"

	"github.com/NotPeppa/ZeroPanel/internal/store"
)

func TestRewriteRawConfigSSL_SwitchCertPreservesCustomConfig(t *testing.T) {
	raw := `server {
    listen 80;
    listen 443 ssl;
    server_name app.example.com;
    # ssl_certificate /old/commented.pem;
    ssl_certificate     /var/lib/zeropanel/certs/1/fullchain.pem;
    ssl_certificate_key /var/lib/zeropanel/certs/1/privkey.pem;

    location /api {
        proxy_pass http://127.0.0.1:8080;
    }
}
`
	newCert := &store.Certificate{
		CertPath: "/var/lib/zeropanel/certs/9/fullchain.pem",
		KeyPath:  "/var/lib/zeropanel/certs/9/privkey.pem",
	}

	if RawConfigHasCertPaths(raw, newCert.CertPath, newCert.KeyPath) {
		t.Fatalf("expected RawConfigHasCertPaths to be false before rewrite")
	}

	got := RewriteRawConfigSSL(raw, newCert, true)

	if !RawConfigHasCertPaths(got, newCert.CertPath, newCert.KeyPath) {
		t.Fatalf("expected RawConfigHasCertPaths to be true after rewrite, got:\n%s", got)
	}
	if strings.Contains(got, "/certs/1/fullchain.pem") || strings.Contains(got, "/certs/1/privkey.pem") {
		t.Fatalf("old cert paths should be replaced, got:\n%s", got)
	}
	if !strings.Contains(got, "# ssl_certificate /old/commented.pem;") {
		t.Fatalf("commented line should be preserved, got:\n%s", got)
	}
	if !strings.Contains(got, "proxy_pass http://127.0.0.1:8080;") {
		t.Fatalf("custom location should be preserved, got:\n%s", got)
	}
	if err := ValidateRawNginxConfig(got); err != nil {
		t.Fatalf("rewritten config failed validation: %v", err)
	}
}

func TestRewriteRawConfigSSL_AttachToHTTPOnlyAndDetach(t *testing.T) {
	rawHTTP := `server {
    listen 80;
    server_name plain.example.com;
    root /var/www/plain;
}
`
	cert := &store.Certificate{
		CertPath: "/var/lib/zeropanel/certs/5/fullchain.pem",
		KeyPath:  "/var/lib/zeropanel/certs/5/privkey.pem",
	}

	attached := RewriteRawConfigSSL(rawHTTP, cert, true)
	for _, want := range []string{
		"listen 443 ssl;",
		"http2 on;",
		"ssl_certificate     /var/lib/zeropanel/certs/5/fullchain.pem;",
		"ssl_certificate_key /var/lib/zeropanel/certs/5/privkey.pem;",
	} {
		if !strings.Contains(attached, want) {
			t.Fatalf("expected %q in attached config, got:\n%s", want, attached)
		}
	}
	if err := ValidateRawNginxConfig(attached); err != nil {
		t.Fatalf("attached config failed validation: %v", err)
	}

	detached := RewriteRawConfigSSL(attached, nil, false)
	if strings.Contains(detached, "ssl_certificate") || strings.Contains(detached, "listen 443 ssl;") {
		t.Fatalf("expected SSL directives removed on detach, got:\n%s", detached)
	}
	if !strings.Contains(detached, "listen 80;") {
		t.Fatalf("expected listen 80 preserved on detach, got:\n%s", detached)
	}
}

func TestRewriteRawConfigSSL_DetachAddsListen80WhenOnly443Existed(t *testing.T) {
	rawHTTPSOnly := `server {
    listen 443 ssl;
    server_name sslonly.example.com;
    ssl_certificate /etc/ssl/a.pem;
    ssl_certificate_key /etc/ssl/a.key;
}
`
	detached := RewriteRawConfigSSL(rawHTTPSOnly, nil, false)
	if strings.Contains(detached, "ssl_certificate") || strings.Contains(detached, "443") {
		t.Fatalf("expected SSL directives removed, got:\n%s", detached)
	}
	if !strings.Contains(detached, "listen 80;") {
		t.Fatalf("expected fallback listen 80; when 443 ssl was the only listener, got:\n%s", detached)
	}
}

func TestRewriteRawConfigSSL_MultiServerSkips301RedirectBlock(t *testing.T) {
	rawMulti := `server {
    listen 80;
    server_name ush.ukeau.com;

    location ^~ /.well-known/acme-challenge/ {
        root /var/lib/zeropanel/acme-webroot;
        default_type "text/plain";
    }

    location / {
        return 301 https://$host$request_uri;
    }
}

server {
    listen 443 ssl;
    http2 on;
    ssl_certificate     /var/lib/zeropanel/certs/1/fullchain.pem;
    ssl_certificate_key /var/lib/zeropanel/certs/1/privkey.pem;
    ssl_protocols       TLSv1.2 TLSv1.3;
    server_name ush.ukeau.com;

    location / {
        proxy_pass http://127.0.0.1:8642;
    }
}
`
	// Detach then re-attach a new certificate: must inject into the 2nd (proxy_pass) server block, NOT the 1st 301 block.
	detached := RewriteRawConfigSSL(rawMulti, nil, false)
	newCert := &store.Certificate{
		CertPath: "/var/lib/zeropanel/certs/2/fullchain.pem",
		KeyPath:  "/var/lib/zeropanel/certs/2/privkey.pem",
	}
	reattached := RewriteRawConfigSSL(detached, newCert, true)

	parts := strings.Split(reattached, "server {")
	if len(parts) != 3 {
		t.Fatalf("expected 2 server blocks, got:\n%s", reattached)
	}
	redirectBlock := parts[1]
	proxyBlock := parts[2]

	if strings.Contains(redirectBlock, "443") || strings.Contains(redirectBlock, "ssl_certificate") {
		t.Fatalf("301 redirect block must NOT receive 443/ssl_certificate, got:\n%s", redirectBlock)
	}
	for _, want := range []string{
		"listen 443 ssl;",
		"ssl_certificate     /var/lib/zeropanel/certs/2/fullchain.pem;",
		"ssl_certificate_key /var/lib/zeropanel/certs/2/privkey.pem;",
		"proxy_pass http://127.0.0.1:8642;",
	} {
		if !strings.Contains(proxyBlock, want) {
			t.Fatalf("expected %q in proxy server block, got:\n%s", want, proxyBlock)
		}
	}
	if err := ValidateRawNginxConfig(reattached); err != nil {
		t.Fatalf("reattached multi-server config failed validation: %v", err)
	}
}
