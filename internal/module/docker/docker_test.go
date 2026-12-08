package docker

import (
	"bytes"
	"context"
	"encoding/binary"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/NotPeppa/ZeroPanel/internal/config"
	"github.com/NotPeppa/ZeroPanel/internal/store"
)

func buildDockerFrame(streamType byte, payload string) []byte {
	hdr := make([]byte, 8)
	hdr[0] = streamType
	binary.BigEndian.PutUint32(hdr[4:8], uint32(len(payload)))
	return append(hdr, []byte(payload)...)
}

func TestDemuxDockerLogsMultiplexedAndRawTTY(t *testing.T) {
	var raw []byte
	raw = append(raw, buildDockerFrame(1, "[stdout] server listening on :80\n")...)
	raw = append(raw, buildDockerFrame(2, "[stderr] notice: worker ready\n")...)

	got := DemuxDockerLogs(raw)
	want := "[stdout] server listening on :80\n[stderr] notice: worker ready\n"
	if got != want {
		t.Fatalf("DemuxDockerLogs mismatch:\ngot:  %q\nwant: %q", got, want)
	}

	// Raw TTY output without 8-byte header must pass through intact
	ttyRaw := []byte("2026-12-06T19:00:00Z Ready to accept connections\n")
	if gotTTY := DemuxDockerLogs(ttyRaw); gotTTY != string(ttyRaw) {
		t.Fatalf("expected TTY log unchanged, got %q", gotTTY)
	}
}

func TestParsePortBindingsAndComposeValidation(t *testing.T) {
	exposed, bindings, err := ParsePortBindings([]string{
		"8080:80",
		"127.0.0.1:16379:6379/tcp",
		"5353:53/udp",
	})
	if err != nil {
		t.Fatalf("ParsePortBindings failed: %v", err)
	}
	if len(exposed) != 3 || bindings["80/tcp"][0]["HostIp"] != "0.0.0.0" || bindings["6379/tcp"][0]["HostIp"] != "127.0.0.1" || bindings["53/udp"][0]["HostPort"] != "5353" {
		t.Fatalf("unexpected bindings: %+v", bindings)
	}

	if _, _, err := ParsePortBindings([]string{"99999:80"}); err == nil {
		t.Fatal("expected out-of-range port rejected")
	}

	svcs, err := ValidateComposeProject("uptime-kuma", `
services:
  kuma:
    image: louislam/uptime-kuma:1
  redis:
    image: redis:7-alpine
`)
	if err != nil || len(svcs) != 2 {
		t.Fatalf("ValidateComposeProject failed: svcs=%v err=%v", svcs, err)
	}

	if _, err := ValidateComposeProject("../escape", "services:\n  a:\n    image: nginx\n"); err == nil {
		t.Fatal("expected path-traversal compose project name rejected")
	}
}

func TestDaemonConfigPreservesCustomKeys(t *testing.T) {
	tmp := t.TempDir()
	daemonPath := filepath.Join(tmp, "daemon.json")
	_ = os.WriteFile(daemonPath, []byte(`{"bip":"172.26.0.1/16","experimental":false}`), 0o644)

	cfg, _ := config.Default()
	mod := &Module{
		cfg:  cfg,
		opts: Options{DaemonConfPath: daemonPath},
	}

	err := mod.writeDaemonConfig(DaemonConfigView{
		RegistryMirrors: []string{"https://mirror.example.com"},
		LiveRestore:     true,
		LogMaxSize:      "50m",
		LogMaxFile:      "3",
	})
	if err != nil {
		t.Fatalf("writeDaemonConfig failed: %v", err)
	}

	rawAfter, err := os.ReadFile(daemonPath)
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(string(rawAfter), `"bip": "172.26.0.1/16"`) {
		t.Fatalf("expected existing custom key bip preserved in daemon.json, got:\n%s", string(rawAfter))
	}

	var parsed map[string]any
	if err := json.Unmarshal(rawAfter, &parsed); err != nil {
		t.Fatal(err)
	}
	view := mod.readDaemonConfig()
	if !view.LiveRestore || len(view.RegistryMirrors) != 1 || view.RegistryMirrors[0] != "https://mirror.example.com" {
		t.Fatalf("unexpected readDaemonConfig view: %+v", view)
	}
}

func TestExternalComposeDiscoverImportInPlaceEditAndSafeUnadopt(t *testing.T) {
	tmp := t.TempDir()
	st, err := store.Open(filepath.Join(tmp, "panel.db"))
	if err != nil {
		t.Fatal(err)
	}
	defer st.Close()

	cfg, _ := config.Default()
	cfg.Paths.DataDir = filepath.Join(tmp, "data")
	panelComposeDir := filepath.Join(tmp, "panel-compose")
	scanRoot := filepath.Join(tmp, "external-apps")
	blogDir := filepath.Join(scanRoot, "my-blog")
	if err := os.MkdirAll(blogDir, 0o750); err != nil {
		t.Fatal(err)
	}
	origYML := "services:\n  web:\n    image: nginx:alpine\n  db:\n    image: postgres:16-alpine\n"
	origEnv := "POSTGRES_DB=blog\n"
	origFile := filepath.Join(blogDir, "docker-compose.yml")
	if err := os.WriteFile(origFile, []byte(origYML), 0o644); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(blogDir, ".env"), []byte(origEnv), 0o600); err != nil {
		t.Fatal(err)
	}

	mod := New(nil, cfg, st, nil, nil, nil, Options{
		SocketPath: filepath.Join(tmp, "nonexistent-docker.sock"),
		ComposeDir: panelComposeDir,
		ScanDirs:   []string{scanRoot},
	})
	mux := http.NewServeMux()
	mod.Register(mux)

	// 1. Discover finds the external directory with docker-compose.yml and .env
	discRec := httptest.NewRecorder()
	mux.ServeHTTP(discRec, httptest.NewRequest(http.MethodGet, "/api/v1/nodes/local/docker/compose/discover", nil))
	if discRec.Code != http.StatusOK {
		t.Fatalf("discover failed: %d %s", discRec.Code, discRec.Body.String())
	}
	var discResp struct {
		Items []DiscoveredComposeProject `json:"items"`
	}
	if err := json.Unmarshal(discRec.Body.Bytes(), &discResp); err != nil {
		t.Fatal(err)
	}
	if len(discResp.Items) != 1 || discResp.Items[0].Name != "my-blog" || discResp.Items[0].ComposeFile != origFile || !discResp.Items[0].HasEnv {
		t.Fatalf("unexpected discovered items: %+v", discResp.Items)
	}

	// 2. Import by directory path preserves docker-compose.yml and reads .env
	impBody, _ := json.Marshal(map[string]string{
		"path":   blogDir,
		"remark": "已有博客栈",
	})
	impRec := httptest.NewRecorder()
	mux.ServeHTTP(impRec, httptest.NewRequest(http.MethodPost, "/api/v1/nodes/local/docker/compose/import", bytes.NewReader(impBody)))
	if impRec.Code != http.StatusCreated {
		t.Fatalf("import failed: %d %s", impRec.Code, impRec.Body.String())
	}
	var impResp struct {
		Item ComposeProjectView `json:"item"`
	}
	if err := json.Unmarshal(impRec.Body.Bytes(), &impResp); err != nil {
		t.Fatal(err)
	}
	if !impResp.Item.IsExternal || impResp.Item.ComposeFile != origFile || impResp.Item.EnvContent != origEnv {
		t.Fatalf("unexpected imported item: %+v", impResp.Item)
	}

	// Duplicate import of the same directory is rejected with 409
	dupRec := httptest.NewRecorder()
	mux.ServeHTTP(dupRec, httptest.NewRequest(http.MethodPost, "/api/v1/nodes/local/docker/compose/import", bytes.NewReader(impBody)))
	if dupRec.Code != http.StatusConflict {
		t.Fatalf("expected 409 on duplicate dir import, got %d %s", dupRec.Code, dupRec.Body.String())
	}

	// Discover no longer lists already-adopted directory
	discRec2 := httptest.NewRecorder()
	mux.ServeHTTP(discRec2, httptest.NewRequest(http.MethodGet, "/api/v1/nodes/local/docker/compose/discover", nil))
	var discResp2 struct {
		Items []DiscoveredComposeProject `json:"items"`
	}
	_ = json.Unmarshal(discRec2.Body.Bytes(), &discResp2)
	if len(discResp2.Items) != 0 {
		t.Fatalf("expected 0 unadopted projects after import, got %+v", discResp2.Items)
	}

	// 3. External SSH edit on disk is picked up live by handleListCompose
	sshEditedYML := origYML + "  cache:\n    image: redis:7-alpine\n"
	if err := os.WriteFile(origFile, []byte(sshEditedYML), 0o644); err != nil {
		t.Fatal(err)
	}
	listRec := httptest.NewRecorder()
	mux.ServeHTTP(listRec, httptest.NewRequest(http.MethodGet, "/api/v1/nodes/local/docker/compose", nil))
	var listResp struct {
		Items []ComposeProjectView `json:"items"`
	}
	if err := json.Unmarshal(listRec.Body.Bytes(), &listResp); err != nil {
		t.Fatal(err)
	}
	if len(listResp.Items) != 1 || len(listResp.Items[0].Services) != 3 || !listResp.Items[0].IsExternal || !listResp.Items[0].FileExists {
		t.Fatalf("expected live disk sync to show 3 services, got %+v", listResp.Items)
	}

	// 4. Updating via panel writes back in-place to docker-compose.yml (does NOT create compose.yaml)
	updatedYML := "services:\n  web:\n    image: nginx:1.27-alpine\n"
	updBody, _ := json.Marshal(map[string]any{
		"compose_yml": updatedYML,
		"env_content": origEnv,
		"remark":      "已更新",
		"redeploy":    false,
	})
	updRec := httptest.NewRecorder()
	mux.ServeHTTP(updRec, httptest.NewRequest(http.MethodPut, "/api/v1/nodes/local/docker/compose/1", bytes.NewReader(updBody)))
	if updRec.Code != http.StatusOK {
		t.Fatalf("update failed: %d %s", updRec.Code, updRec.Body.String())
	}
	diskAfter, _ := os.ReadFile(origFile)
	if string(diskAfter) != updatedYML {
		t.Fatalf("expected original docker-compose.yml updated in-place, got: %q", string(diskAfter))
	}
	if _, err := os.Stat(filepath.Join(blogDir, "compose.yaml")); !os.IsNotExist(err) {
		t.Fatalf("should NOT have created duplicate compose.yaml alongside docker-compose.yml")
	}

	// 5. Deleting external project even with purge_files=true MUST NEVER delete external directory
	delRec := httptest.NewRecorder()
	mux.ServeHTTP(delRec, httptest.NewRequest(http.MethodDelete, "/api/v1/nodes/local/docker/compose/1?down=false&purge_files=true", nil))
	if delRec.Code != http.StatusOK {
		t.Fatalf("delete failed: %d %s", delRec.Code, delRec.Body.String())
	}
	if _, err := os.Stat(origFile); err != nil {
		t.Fatalf("external docker-compose.yml must NOT be deleted when unadopting: %v", err)
	}
	remaining, err := st.ListComposeProjects(context.Background())
	if err != nil || len(remaining) != 0 {
		t.Fatalf("expected 0 managed records after unadopt, got %+v (err=%v)", remaining, err)
	}
}

func TestSortContainersByComposeGroupsSiblingsTogether(t *testing.T) {
	items := []ContainerSummary{
		{Name: "standalone-redis", State: "running"},
		{Name: "netmaker-ui-1", ComposeProject: "netmaker", ComposeService: "netmaker-ui", ComposeConfigFiles: "/opt/netmaker/docker-compose.yml", State: "running"},
		{Name: "blog-db-1", ComposeProject: "blog", ComposeService: "db", ComposeConfigFiles: "/srv/blog/compose.yaml", State: "running"},
		{Name: "standalone-old", State: "exited"},
		{Name: "netmaker-server-1", ComposeProject: "netmaker", ComposeService: "netmaker", ComposeConfigFiles: "/opt/netmaker/docker-compose.yml", State: "running"},
		{Name: "blog-web-1", ComposeProject: "blog", ComposeService: "web", ComposeConfigFiles: "/srv/blog/compose.yaml", State: "running"},
	}

	SortContainersByCompose(items)

	gotNames := make([]string, len(items))
	for i, c := range items {
		gotNames[i] = c.Name
	}
	wantNames := []string{
		"blog-db-1",
		"blog-web-1",
		"netmaker-server-1",
		"netmaker-ui-1",
		"standalone-redis",
		"standalone-old",
	}
	if strings.Join(gotNames, ",") != strings.Join(wantNames, ",") {
		t.Fatalf("unexpected container order:\ngot:  %v\nwant: %v", gotNames, wantNames)
	}
}
