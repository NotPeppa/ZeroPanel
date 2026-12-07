package docker

import (
	"encoding/binary"
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/NotPeppa/ZeroPanel/internal/config"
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
