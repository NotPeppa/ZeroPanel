package fail2ban

import (
	"bytes"
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/NotPeppa/ZeroPanel/internal/config"
	"github.com/NotPeppa/ZeroPanel/internal/store"
	"github.com/NotPeppa/ZeroPanel/internal/system/platform"
	"github.com/NotPeppa/ZeroPanel/internal/task"
)

func TestParseJailDetailOutput(t *testing.T) {
	sample := strings.Join([]string{
		"Status for the jail: sshd",
		"|- Filter",
		"|  |- Currently failed:\t3",
		"|  |- Total failed:\t42",
		"|  `- File list:\t/var/log/auth.log",
		"`- Actions",
		"   |- Currently banned:\t2",
		"   |- Total banned:\t19",
		"   `- Banned IP list:\t198.51.100.12 203.0.113.88",
	}, "\n")

	js := parseJailDetailOutput("sshd", sample)
	if js.CurrentlyFailed != 3 || js.TotalFailed != 42 || js.CurrentlyBanned != 2 || js.TotalBanned != 19 {
		t.Fatalf("unexpected jail counts: %+v", js)
	}
	if len(js.BannedIPs) != 2 || js.BannedIPs[0] != "198.51.100.12" || js.BannedIPs[1] != "203.0.113.88" {
		t.Fatalf("unexpected banned IPs: %+v", js.BannedIPs)
	}
}

func TestFail2banLifecycleBanUnbanAndSelfLockoutGuard(t *testing.T) {
	tmp := t.TempDir()
	st, err := store.Open(filepath.Join(tmp, "panel.db"))
	if err != nil {
		t.Fatalf("open store: %v", err)
	}
	defer st.Close()

	cfg, err := config.Default()
	if err != nil {
		t.Fatalf("default cfg: %v", err)
	}
	cfg.Paths.DataDir = filepath.Join(tmp, "data")
	cfg.Paths.LogDir = filepath.Join(tmp, "log")

	tasks := task.NewManager(st, cfg.Paths.LogDir)
	plat := platform.Detect(nil)
	mod := New(plat, cfg, st, tasks, nil)

	mux := http.NewServeMux()
	mod.Register(mux)

	doReq := func(method, path string, payload any) *httptest.ResponseRecorder {
		var body bytes.Buffer
		if payload != nil {
			_ = json.NewEncoder(&body).Encode(payload)
		}
		req := httptest.NewRequest(method, path, &body)
		rec := httptest.NewRecorder()
		mux.ServeHTTP(rec, req)
		return rec
	}

	waitTaskDone := func(taskID string) {
		deadline := time.Now().Add(5 * time.Second)
		for time.Now().Before(deadline) {
			tr, err := st.GetTask(context.Background(), taskID)
			if err == nil && tr.Status == "success" {
				return
			}
			if err == nil && tr.Status == "failed" {
				t.Fatalf("task %s failed: %s", taskID, tr.ErrorMsg)
			}
			time.Sleep(30 * time.Millisecond)
		}
		t.Fatalf("timeout waiting for task %s", taskID)
	}

	// 1. Install Fail2ban plugin
	instRec := doReq("POST", "/api/v1/nodes/local/fail2ban/install", map[string]any{})
	if instRec.Code != http.StatusAccepted {
		t.Fatalf("expected 202 on install, got %d: %s", instRec.Code, instRec.Body.String())
	}
	var taskResp struct {
		TaskID string `json:"task_id"`
	}
	_ = json.Unmarshal(instRec.Body.Bytes(), &taskResp)
	waitTaskDone(taskResp.TaskID)

	if !IsInstalled(context.Background(), plat, st) {
		t.Fatal("expected IsInstalled == true after install")
	}
	rawConf, err := os.ReadFile(mod.localJailConfigPath())
	if err != nil || !strings.Contains(string(rawConf), "[sshd]") {
		t.Fatalf("expected jail.local file with [sshd], err=%v content=%s", err, string(rawConf))
	}

	// 2. Update jail policy config
	updRec := doReq("PUT", "/api/v1/nodes/local/fail2ban/config", JailConfig{
		IgnoreIP:         "127.0.0.1/8 ::1 10.0.0.0/8",
		BanTimeSec:       86400,
		FindTimeSec:      600,
		MaxRetry:         4,
		SSHDEnabled:      true,
		SSHDPort:         "22,2222",
		NginxAuthEnabled: true,
	})
	if updRec.Code != http.StatusOK {
		t.Fatalf("expected 200 on update config, got %d: %s", updRec.Code, updRec.Body.String())
	}

	// 3. Ban attacker IP + verify self-lockout blocks banning 127.0.0.1
	selfBan := doReq("POST", "/api/v1/nodes/local/fail2ban/ban", map[string]any{
		"jail": "sshd",
		"ip":   "127.0.0.1",
	})
	if selfBan.Code != http.StatusBadRequest {
		t.Fatalf("expected 400 SELF_LOCKOUT_PREVENTED on loopback/client IP, got %d", selfBan.Code)
	}

	banRec := doReq("POST", "/api/v1/nodes/local/fail2ban/ban", map[string]any{
		"jail": "sshd",
		"ip":   "198.51.100.77",
	})
	if banRec.Code != http.StatusOK {
		t.Fatalf("expected 200 on manual ban, got %d: %s", banRec.Code, banRec.Body.String())
	}

	stRec := doReq("GET", "/api/v1/nodes/local/fail2ban/status", nil)
	var stBody struct {
		Installed bool            `json:"installed"`
		BannedIPs []BannedIPEntry `json:"banned_ips"`
	}
	_ = json.Unmarshal(stRec.Body.Bytes(), &stBody)
	if !stBody.Installed || len(stBody.BannedIPs) != 1 || stBody.BannedIPs[0].IP != "198.51.100.77" {
		t.Fatalf("expected 198.51.100.77 in banned_ips, got %+v", stBody)
	}

	// 4. Unban IP
	unbanRec := doReq("POST", "/api/v1/nodes/local/fail2ban/unban", map[string]any{
		"jail": "sshd",
		"ip":   "198.51.100.77",
	})
	if unbanRec.Code != http.StatusOK {
		t.Fatalf("expected 200 on unban, got %d", unbanRec.Code)
	}

	// 5. Uninstall Fail2ban plugin -> IsInstalled returns false (hides sidebar menu in Scheme A!)
	uninstRec := doReq("DELETE", "/api/v1/nodes/local/fail2ban", nil)
	if uninstRec.Code != http.StatusAccepted {
		t.Fatalf("expected 202 on uninstall, got %d", uninstRec.Code)
	}
	_ = json.Unmarshal(uninstRec.Body.Bytes(), &taskResp)
	waitTaskDone(taskResp.TaskID)

	if IsInstalled(context.Background(), plat, st) {
		t.Fatal("expected IsInstalled == false after uninstall")
	}
}
