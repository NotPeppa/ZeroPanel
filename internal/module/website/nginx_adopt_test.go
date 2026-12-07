//go:build unix

package website

import (
	"context"
	"io"
	"log/slog"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/NotPeppa/ZeroPanel/internal/config"
	"github.com/NotPeppa/ZeroPanel/internal/security"
	"github.com/NotPeppa/ZeroPanel/internal/store"
	sysExec "github.com/NotPeppa/ZeroPanel/internal/system/exec"
	"github.com/NotPeppa/ZeroPanel/internal/system/platform"
)

func TestExternalNginxDiscoverInPlaceEditAndOneClickAdopt(t *testing.T) {
	ctx := context.Background()
	tmp := t.TempDir()

	cfg, _ := config.Default()
	cfg.Paths.DataDir = filepath.Join(tmp, "data")
	cfg.Paths.LogDir = filepath.Join(tmp, "log")
	cfg.Paths.RunDir = filepath.Join(tmp, "run")
	_ = os.MkdirAll(cfg.Paths.DataDir, 0o755)
	_ = os.MkdirAll(cfg.Paths.LogDir, 0o755)
	_ = os.MkdirAll(cfg.Paths.RunDir, 0o755)

	st, err := store.Open(cfg.DBPath())
	if err != nil {
		t.Fatalf("store.Open: %v", err)
	}
	defer st.Close()

	logger := slog.New(slog.NewTextHandler(io.Discard, nil))
	plat := platform.Detect(logger)
	mod := New(plat, cfg, st, nil, sysExec.NewRunner(logger))

	// Prepare mock /etc/nginx structure in dev mode (<data_dir>/webserver/nginx)
	ngRoot := filepath.Join(cfg.Paths.DataDir, "webserver", "nginx")
	confD := filepath.Join(ngRoot, "conf.d")
	sitesAvail := filepath.Join(ngRoot, "sites-available")
	sitesEnabled := filepath.Join(ngRoot, "sites-enabled")
	for _, d := range []string{confD, sitesAvail, sitesEnabled} {
		if err := os.MkdirAll(d, 0o755); err != nil {
			t.Fatal(err)
		}
	}

	// 1. Main nginx.conf
	mainConfPath := filepath.Join(ngRoot, "nginx.conf")
	if err := os.WriteFile(mainConfPath, []byte("worker_processes auto;\nhttp {\n    include conf.d/*.conf;\n    include sites-enabled/*;\n}\n"), 0o644); err != nil {
		t.Fatal(err)
	}

	// 2. Real X.509 certificate for existing Certbot-style HTTPS reverse proxy config
	certDir := filepath.Join(tmp, "letsencrypt", "app.example.com")
	_ = os.MkdirAll(certDir, 0o755)
	certPath := filepath.Join(certDir, "fullchain.pem")
	keyPath := filepath.Join(certDir, "privkey.pem")
	if err := security.EnsureSelfSignedCert(certPath, keyPath, "app.example.com"); err != nil {
		t.Fatalf("EnsureSelfSignedCert: %v", err)
	}

	appConfPath := filepath.Join(confD, "app.conf")
	appConfContent := `upstream backend_pool {
    server 127.0.0.1:4000;
}

server {
    listen 80;
    server_name app.example.com www.app.example.com;
    return 301 https://$host$request_uri;
}

server {
    listen 443 ssl;
    server_name app.example.com www.app.example.com;
    ssl_certificate ` + certPath + `;
    ssl_certificate_key ` + keyPath + `;

    location / {
        proxy_pass http://backend_pool;
    }
}
`
	if err := os.WriteFile(appConfPath, []byte(appConfContent), 0o644); err != nil {
		t.Fatal(err)
	}

	// 3. Symlinked site in sites-enabled -> sites-available (without .conf extension, Debian/Ubuntu style)
	blogAvailPath := filepath.Join(sitesAvail, "blog")
	blogEnabledSym := filepath.Join(sitesEnabled, "blog")
	blogContent := `server {
    listen 80;
    server_name blog.example.com;
    root /var/www/blog;
    index index.html;
}
`
	if err := os.WriteFile(blogAvailPath, []byte(blogContent), 0o644); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(blogAvailPath, blogEnabledSym); err != nil {
		t.Fatal(err)
	}

	// Discover external configs
	discovered, err := mod.ListExternalNginxConfigs(ctx)
	if err != nil {
		t.Fatalf("ListExternalNginxConfigs: %v", err)
	}
	if len(discovered) != 3 {
		t.Fatalf("expected 3 discovered files (nginx.conf + app.conf + blog), got %d: %+v", len(discovered), discovered)
	}

	// Verify Certbot 80+443 dual-block merged into 1 single AdoptCandidate with ForceHTTPS=true
	var appView *ExternalNginxFileView
	var blogView *ExternalNginxFileView
	for i := range discovered {
		switch discovered[i].Path {
		case appConfPath:
			appView = &discovered[i]
		case blogEnabledSym:
			blogView = &discovered[i]
		}
	}
	if appView == nil || !appView.Adoptable || len(appView.Candidates) != 1 {
		t.Fatalf("expected app.conf adoptable with 1 merged candidate, got %+v", appView)
	}
	if !appView.Candidates[0].ForceHTTPS || appView.Candidates[0].SiteType != "proxy" {
		t.Fatalf("expected merged candidate ForceHTTPS=true and SiteType=proxy, got %+v", appView.Candidates[0])
	}
	if blogView == nil || !blogView.IsSymlink || !blogView.Adoptable {
		t.Fatalf("expected symlinked blog adoptable, got %+v", blogView)
	}

	// Path security guard: reject reading arbitrary OS files
	if _, _, _, _, err := mod.ngEngine.ReadExternalConfigFile("/etc/passwd"); err == nil {
		t.Fatal("expected path outside nginx root to be rejected")
	}

	// Mode A In-place edit: syntax error (unbalanced brace) must be rejected without corrupting file
	if err := mod.ngEngine.SaveExternalConfigFile(blogEnabledSym, "server { listen 80; "); err == nil {
		t.Fatal("expected unbalanced brace error")
	}
	afterBadEdit, _ := os.ReadFile(blogAvailPath)
	if string(afterBadEdit) != blogContent {
		t.Fatal("failed edit must not modify original file")
	}

	// Valid Mode A edit through symlink updates sites-available target while keeping symlink intact
	updatedBlog := strings.ReplaceAll(blogContent, "index index.html;", "index index.html index.htm;")
	if err := mod.ngEngine.SaveExternalConfigFile(blogEnabledSym, updatedBlog); err != nil {
		t.Fatalf("SaveExternalConfigFile valid edit: %v", err)
	}
	fiSym, _ := os.Lstat(blogEnabledSym)
	if fiSym.Mode()&os.ModeSymlink == 0 {
		t.Fatal("expected sites-enabled/blog to remain a symlink after Mode A save")
	}

	// Mode B One-Click Batch Adoption (preserveRaw = true)
	res, err := mod.AdoptExternalNginxFiles(ctx, []string{appConfPath, blogEnabledSym}, true)
	if err != nil {
		t.Fatalf("AdoptExternalNginxFiles failed: %v", err)
	}
	if res.AdoptedSitesCount != 2 || res.ImportedCerts != 1 {
		t.Fatalf("expected 2 adopted sites and 1 imported SSL cert, got %+v", res)
	}

	// Verify original conf.d/app.conf archived to .zp-adopted.bak and sites-enabled/blog symlink moved to adopted-backups
	if _, err := os.Stat(appConfPath); !os.IsNotExist(err) {
		t.Fatal("expected original conf.d/app.conf archived away")
	}
	if _, err := os.Stat(appConfPath + ".zp-adopted.bak"); err != nil {
		t.Fatalf("expected .zp-adopted.bak backup file: %v", err)
	}
	if _, err := os.Lstat(blogEnabledSym); !os.IsNotExist(err) {
		t.Fatal("expected sites-enabled/blog symlink moved out of sites-enabled")
	}
	if _, err := os.Stat(blogAvailPath); err != nil {
		t.Fatal("expected sites-available/blog original target preserved untouched")
	}

	// Verify managed conf rendered with upstream pool preserved
	managed1, err := os.ReadFile(filepath.Join(ngRoot, "sites", "1.conf"))
	if err != nil || !strings.Contains(string(managed1), "upstream backend_pool") {
		t.Fatalf("expected managed sites/1.conf to preserve upstream block, err=%v:\n%s", err, string(managed1))
	}

	// Subsequent scan should have 0 adoptable files left
	afterScan, _ := mod.ListExternalNginxConfigs(ctx)
	for _, it := range afterScan {
		if it.Adoptable {
			t.Fatalf("expected 0 remaining adoptable files, found %+v", it)
		}
	}
}

func TestExternalCaddyDiscoverCertMagicAutoCertEditAndAdopt(t *testing.T) {
	ctx := context.Background()
	tmp := t.TempDir()

	cfg, _ := config.Default()
	cfg.Paths.DataDir = filepath.Join(tmp, "data")
	cfg.Paths.LogDir = filepath.Join(tmp, "log")
	cfg.Paths.RunDir = filepath.Join(tmp, "run")
	_ = os.MkdirAll(cfg.Paths.DataDir, 0o755)
	_ = os.MkdirAll(cfg.Paths.LogDir, 0o755)
	_ = os.MkdirAll(cfg.Paths.RunDir, 0o755)

	st, err := store.Open(cfg.DBPath())
	if err != nil {
		t.Fatalf("store.Open: %v", err)
	}
	defer st.Close()

	logger := slog.New(slog.NewTextHandler(io.Discard, nil))
	plat := platform.Detect(logger)
	mod := New(plat, cfg, st, nil, sysExec.NewRunner(logger))

	// Prepare mock /etc/caddy structure in dev mode (<data_dir>/webserver/caddy)
	cdRoot := filepath.Join(cfg.Paths.DataDir, "webserver", "caddy")
	confD := filepath.Join(cdRoot, "conf.d")
	certMagicDir := filepath.Join(cdRoot, "caddy-data", "certificates", "acme-v02.api.letsencrypt.org-directory", "api.example.com")
	for _, d := range []string{confD, certMagicDir} {
		if err := os.MkdirAll(d, 0o755); err != nil {
			t.Fatal(err)
		}
	}

	// 1. Pre-populate CertMagic issued certificate for api.example.com (simulating Caddy Auto-HTTPS local cert store)
	certPath := filepath.Join(certMagicDir, "api.example.com.crt")
	keyPath := filepath.Join(certMagicDir, "api.example.com.key")
	if err := security.EnsureSelfSignedCert(certPath, keyPath, "api.example.com"); err != nil {
		t.Fatalf("EnsureSelfSignedCert: %v", err)
	}

	// 2. Main Caddyfile with global options block {}, snippet (common), HTTP->HTTPS companion redir, and reverse_proxy site
	caddyfilePath := filepath.Join(cdRoot, "Caddyfile")
	caddyfileContent := `{
	email ops@example.com
}

(common) {
	encode zstd gzip
}

http://api.example.com {
	redir https://{host}{uri} permanent
}

api.example.com, v2.api.example.com {
	import common
	reverse_proxy 127.0.0.1:5000
}

import conf.d/*.caddy
`
	if err := os.WriteFile(caddyfilePath, []byte(caddyfileContent), 0o644); err != nil {
		t.Fatal(err)
	}

	// 3. Drop-in static site conf.d/docs.caddy
	docsPath := filepath.Join(confD, "docs.caddy")
	docsContent := `docs.example.com {
	root * /var/www/docs
	file_server
}
`
	if err := os.WriteFile(docsPath, []byte(docsContent), 0o644); err != nil {
		t.Fatal(err)
	}

	// 4. Unmanaged native Caddy JSON config (extra.json) alongside future zeropanel.json
	extraJSONPath := filepath.Join(cdRoot, "extra.json")
	extraJSONContent := `{
  "apps": {
    "http": {
      "servers": {
        "srv0": {
          "listen": [":443"],
          "routes": [
            {
              "match": [{"host": ["json.example.com"]}],
              "handle": [
                {
                  "handler": "reverse_proxy",
                  "upstreams": [{"dial": "127.0.0.1:7070"}]
                }
              ],
              "terminal": true
            }
          ]
        }
      }
    }
  }
}
`
	if err := os.WriteFile(extraJSONPath, []byte(extraJSONContent), 0o644); err != nil {
		t.Fatal(err)
	}

	// Also create a dummy zeropanel.json to ensure ZeroPanel's own managed config is strictly excluded from external discovery
	managedZPJSON := filepath.Join(cdRoot, "zeropanel.json")
	if err := os.WriteFile(managedZPJSON, []byte(`{"apps":{}}`), 0o644); err != nil {
		t.Fatal(err)
	}

	// Discover external Caddy configs
	discovered, err := mod.ListExternalCaddyConfigs(ctx)
	if err != nil {
		t.Fatalf("ListExternalCaddyConfigs: %v", err)
	}
	if len(discovered) != 3 {
		t.Fatalf("expected 3 external Caddy files (Caddyfile + conf.d/docs.caddy + extra.json, excluding zeropanel.json), got %d: %+v", len(discovered), discovered)
	}

	var mainView, docsView, jsonView *ExternalWebFileView
	for i := range discovered {
		switch discovered[i].Path {
		case caddyfilePath:
			mainView = &discovered[i]
		case docsPath:
			docsView = &discovered[i]
		case extraJSONPath:
			jsonView = &discovered[i]
		}
	}
	if mainView == nil || !mainView.IsMainConfig || !mainView.Adoptable || len(mainView.Candidates) != 1 {
		t.Fatalf("expected main Caddyfile adoptable with 1 merged candidate (global {} & (common) skipped, http:// redir merged), got %+v", mainView)
	}
	if mainView.Candidates[0].SiteType != "proxy" || mainView.Candidates[0].ProxyUpstream != "http://127.0.0.1:5000" {
		t.Fatalf("unexpected Caddyfile proxy candidate: %+v", mainView.Candidates[0])
	}
	if mainView.Candidates[0].SSLCertPath != certPath || mainView.Candidates[0].SSLKeyPath != keyPath || !mainView.Candidates[0].ForceHTTPS {
		t.Fatalf("expected CertMagic local cert auto-discovered for api.example.com, got %+v", mainView.Candidates[0])
	}
	if docsView == nil || !docsView.Adoptable || len(docsView.Candidates) != 1 || docsView.Candidates[0].RootDir != "/var/www/docs" {
		t.Fatalf("unexpected docs.caddy static candidate: %+v", docsView)
	}
	if jsonView == nil || jsonView.Format != "json" || !jsonView.Adoptable || len(jsonView.Candidates) != 1 || jsonView.Candidates[0].ProxyUpstream != "http://127.0.0.1:7070" {
		t.Fatalf("unexpected extra.json candidate: %+v", jsonView)
	}

	// Security guards: reject arbitrary OS paths AND reject ZeroPanel's own zeropanel.json
	if _, _, _, _, err := mod.cdEngine.ReadExternalConfigFile("/etc/passwd"); err == nil {
		t.Fatal("expected /etc/passwd rejected")
	}
	if _, _, _, _, err := mod.cdEngine.ReadExternalConfigFile(managedZPJSON); err == nil {
		t.Fatal("expected zeropanel.json rejected from external file editor")
	}

	// Mode A In-place edit validation: reject unbalanced Caddyfile braces & malformed JSON without touching disk
	if err := mod.cdEngine.SaveExternalConfigFile(docsPath, "docs.example.com {\n\troot * /var/www/docs\n"); err == nil {
		t.Fatal("expected unbalanced brace error on Caddyfile save")
	}
	afterBadDocs, _ := os.ReadFile(docsPath)
	if string(afterBadDocs) != docsContent {
		t.Fatal("failed Caddyfile edit must not modify original file")
	}
	if err := mod.cdEngine.SaveExternalConfigFile(extraJSONPath, `{"apps": broken`); err == nil {
		t.Fatal("expected JSON syntax error on .json save")
	}

	// Valid Mode A edit on Caddyfile
	updatedDocs := strings.ReplaceAll(docsContent, "/var/www/docs", "/var/www/docs-v2")
	if err := mod.cdEngine.SaveExternalConfigFile(docsPath, updatedDocs); err != nil {
		t.Fatalf("SaveExternalConfigFile valid Caddyfile edit: %v", err)
	}

	// Mode B One-Click Batch Adoption (preserveRaw = false -> engine-agnostic template mode)
	res, err := mod.AdoptExternalCaddyFiles(ctx, []string{caddyfilePath, docsPath, extraJSONPath}, false)
	if err != nil {
		t.Fatalf("AdoptExternalCaddyFiles failed: %v", err)
	}
	if res.AdoptedSitesCount != 3 || res.ImportedCerts != 1 {
		t.Fatalf("expected 3 adopted sites and 1 auto-imported CertMagic cert, got %+v", res)
	}

	// Active engine should automatically switch to caddy (since panel previously had 0 sites)
	activeEng, _ := st.GetActiveWebServer(ctx)
	if activeEng != "caddy" {
		t.Fatalf("expected active engine switched to caddy, got %q", activeEng)
	}

	// Verify originals archived cleanly
	if _, err := os.Stat(caddyfilePath); !os.IsNotExist(err) {
		t.Fatal("expected Caddyfile archived away")
	}
	if _, err := os.Stat(caddyfilePath + ".zp-adopted.bak"); err != nil {
		t.Fatalf("expected Caddyfile.zp-adopted.bak: %v", err)
	}
	if _, err := os.Stat(docsPath); !os.IsNotExist(err) {
		t.Fatal("expected conf.d/docs.caddy moved to adopted-backups")
	}

	// Verify rendered zeropanel.json includes all 3 adopted sites + :443 TLS load_files
	renderedBytes, err := os.ReadFile(managedZPJSON)
	if err != nil {
		t.Fatalf("read rendered zeropanel.json: %v", err)
	}
	rendered := string(renderedBytes)
	for _, mustHave := range []string{
		"127.0.0.1:5000",
		"/var/www/docs-v2",
		"127.0.0.1:7070",
		certPath,
		`":443"`,
	} {
		if !strings.Contains(rendered, mustHave) {
			t.Fatalf("expected rendered zeropanel.json to contain %q, got:\n%s", mustHave, rendered)
		}
	}

	// Subsequent scan must report 0 remaining external configs
	afterScan, err := mod.ListExternalCaddyConfigs(ctx)
	if err != nil {
		t.Fatalf("post-adopt ListExternalCaddyConfigs: %v", err)
	}
	for _, it := range afterScan {
		if it.Adoptable {
			t.Fatalf("expected 0 remaining adoptable Caddy files, found %+v", it)
		}
	}
}
