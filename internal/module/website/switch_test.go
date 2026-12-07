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
	"github.com/NotPeppa/ZeroPanel/internal/store"
	sysExec "github.com/NotPeppa/ZeroPanel/internal/system/exec"
	"github.com/NotPeppa/ZeroPanel/internal/system/platform"
)

func TestSwitchEngineUninstalledGuardPrecheckAndBidirectionalRender(t *testing.T) {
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

	// Seed active=nginx (installed), caddy=uninstalled
	_ = st.SetActiveWebServer(ctx, "nginx")
	_ = st.SetSetting(ctx, "dev_plugin_nginx", "1")
	_ = st.SetSetting(ctx, "dev_plugin_caddy", "0")

	// Create a Java proxy site with a custom Nginx snippet
	createdSite, err := st.CreateSite(ctx, &store.Site{
		Name:          "Java Order API",
		Domains:       []string{"order.example.com"},
		SiteType:      "java",
		RootDir:       filepath.Join(tmp, "www", "order"),
		SiteUser:      "zp_order",
		ProxyUpstream: "http://127.0.0.1:8088",
		AppPort:       8088,
		AppRuntime:    "system",
		AppEntry:      "app.jar",
		GzipEnabled:   true,
		CustomConfig:  "add_header X-Powered-By ZeroPanel;",
		Enabled:       true,
	})
	if err != nil {
		t.Fatalf("CreateSite: %v", err)
	}

	// 1. Attempting to switch to uninstalled Caddy must be blocked without changing active engine
	if _, err := mod.SwitchEngine(ctx, "caddy"); err == nil {
		t.Fatal("expected error when switching to uninstalled Caddy")
	} else if _, ok := err.(*engineNotInstalledError); !ok {
		t.Fatalf("expected *engineNotInstalledError, got %T: %v", err, err)
	}
	if active, _ := st.GetActiveWebServer(ctx); active != "nginx" {
		t.Fatalf("expected active engine preserved as nginx, got %q", active)
	}

	// 2. Mark Caddy installed; lock raw Nginx override on site -> pre-flight must block switch before changing active engine
	_ = st.SetSetting(ctx, "dev_plugin_caddy", "1")
	siteRec, _ := st.GetSite(ctx, createdSite.ID)
	siteRec.RawWebConfig = "server {\n    listen 80;\n    server_name order.example.com;\n}"
	if err := st.UpdateSite(ctx, siteRec); err != nil {
		t.Fatalf("UpdateSite raw override: %v", err)
	}

	if _, err := mod.SwitchEngine(ctx, "caddy"); err == nil || !strings.Contains(err.Error(), "完整配置覆盖") {
		t.Fatalf("expected pre-flight raw Nginx override block when switching to Caddy, got: %v", err)
	}
	if active, _ := st.GetActiveWebServer(ctx); active != "nginx" {
		t.Fatalf("expected active engine still nginx after pre-flight block, got %q", active)
	}

	// 3. Reset back to standard template mode -> switch to Caddy succeeds with custom_config warning & renders Caddy JSON
	siteRec.RawWebConfig = ""
	if err := st.UpdateSite(ctx, siteRec); err != nil {
		t.Fatalf("UpdateSite reset template: %v", err)
	}
	warnings, err := mod.SwitchEngine(ctx, "caddy")
	if err != nil {
		t.Fatalf("SwitchEngine(caddy) failed: %v", err)
	}
	if len(warnings) != 1 || !strings.Contains(warnings[0], "Java Order API") {
		t.Fatalf("expected custom_config compatibility warning, got %+v", warnings)
	}
	if active, _ := st.GetActiveWebServer(ctx); active != "caddy" {
		t.Fatalf("expected active engine=caddy, got %q", active)
	}
	caddyCfgBytes, err := os.ReadFile(filepath.Join(cfg.Paths.DataDir, "webserver", "caddy", "zeropanel.json"))
	if err != nil || !strings.Contains(string(caddyCfgBytes), "127.0.0.1:8088") {
		t.Fatalf("expected Caddy zeropanel.json rendered with Java upstream 127.0.0.1:8088, err=%v", err)
	}

	// 4. Switch back to Nginx seamlessly -> renders sites/<id>.conf with proxy_pass
	if _, err := mod.SwitchEngine(ctx, "nginx"); err != nil {
		t.Fatalf("SwitchEngine(nginx) failed: %v", err)
	}
	if active, _ := st.GetActiveWebServer(ctx); active != "nginx" {
		t.Fatalf("expected active engine=nginx, got %q", active)
	}
	nginxConfBytes, err := os.ReadFile(filepath.Join(cfg.Paths.DataDir, "webserver", "nginx", "sites", "1.conf"))
	if err != nil || !strings.Contains(string(nginxConfBytes), "proxy_pass http://127.0.0.1:8088;") {
		t.Fatalf("expected Nginx site conf rendered with proxy_pass, err=%v", err)
	}
}
