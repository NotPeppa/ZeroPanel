package ftp

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/NotPeppa/ZeroPanel/internal/config"
	"github.com/NotPeppa/ZeroPanel/internal/security"
	"github.com/NotPeppa/ZeroPanel/internal/store"
	"github.com/NotPeppa/ZeroPanel/internal/system/platform"
	"github.com/NotPeppa/ZeroPanel/internal/task"
)

func TestFTPLifecycleUsersChrootGuardsAndWhitelistSync(t *testing.T) {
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

	key, err := security.LoadOrCreateSecretKey(filepath.Join(tmp, "secret.key"))
	if err != nil {
		t.Fatalf("secret key: %v", err)
	}
	sealBox, err := security.NewSealBox(key)
	if err != nil {
		t.Fatalf("sealBox: %v", err)
	}

	tasks := task.NewManager(st, cfg.Paths.LogDir)
	plat := platform.Detect(nil)
	mod := New(plat, cfg, st, sealBox, tasks, nil)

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

	// 1. Install FTP plugin
	instRec := doReq("POST", "/api/v1/nodes/local/ftp/install", map[string]any{})
	if instRec.Code != http.StatusAccepted {
		t.Fatalf("expected 202 on install, got %d: %s", instRec.Code, instRec.Body.String())
	}
	var taskResp struct {
		TaskID string `json:"task_id"`
	}
	_ = json.Unmarshal(instRec.Body.Bytes(), &taskResp)
	waitTaskDone(taskResp.TaskID)

	if !IsInstalled(context.Background(), plat, st) {
		t.Fatal("expected FTP IsInstalled == true after install")
	}
	mainConfBytes, err := os.ReadFile(mod.mainConfPath())
	if err != nil {
		t.Fatalf("read main vsftpd.conf: %v", err)
	}
	for _, must := range []string{"anonymous_enable=NO", "chroot_local_user=YES", "userlist_deny=NO", "pasv_min_port=39000"} {
		if !strings.Contains(string(mainConfBytes), must) {
			t.Fatalf("vsftpd.conf missing %q:\n%s", must, string(mainConfBytes))
		}
	}

	// 2. Security boundary guards: reject forbidden system accounts & dangerous system paths
	for _, badUser := range []string{"root", "zeropanel", "zp_blog"} {
		rec := doReq("POST", "/api/v1/nodes/local/ftp/users", map[string]any{
			"username": badUser,
			"root_dir": filepath.Join(tmp, "www"),
		})
		if rec.Code != http.StatusBadRequest {
			t.Fatalf("expected 400 rejecting reserved username %q, got %d", badUser, rec.Code)
		}
	}
	for _, badPath := range []string{"/", "/etc", "/etc/ssh", "/var/lib/zeropanel"} {
		rec := doReq("POST", "/api/v1/nodes/local/ftp/users", map[string]any{
			"username": "web_editor",
			"root_dir": badPath,
		})
		if rec.Code != http.StatusBadRequest {
			t.Fatalf("expected 400 rejecting sensitive path %q, got %d", badPath, rec.Code)
		}
	}

	// 3. Create valid chrooted FTP account with auto-generated password
	siteDir := filepath.Join(tmp, "www", "site1")
	createRec := doReq("POST", "/api/v1/nodes/local/ftp/users", map[string]any{
		"username": "site1_ftp",
		"root_dir": siteDir,
		"writable": true,
		"remark":   "Main site publisher",
	})
	if createRec.Code != http.StatusCreated {
		t.Fatalf("expected 201 creating FTP user, got %d: %s", createRec.Code, createRec.Body.String())
	}
	var createData struct {
		Item     store.FTPUser `json:"item"`
		Password string        `json:"password"`
	}
	_ = json.Unmarshal(createRec.Body.Bytes(), &createData)
	if len(createData.Password) < 12 {
		t.Fatalf("expected strong generated password, got %q", createData.Password)
	}

	// Verify SealBox reveal returns exact password
	revRec := doReq("POST", fmt.Sprintf("/api/v1/nodes/local/ftp/users/%d/reveal", createData.Item.ID), nil)
	if revRec.Code != http.StatusOK || !strings.Contains(revRec.Body.String(), createData.Password) {
		t.Fatalf("expected revealed password to match, got %d: %s", revRec.Code, revRec.Body.String())
	}

	// Verify user_list whitelist and per-user config
	uListBytes, _ := os.ReadFile(mod.userListPath())
	if strings.TrimSpace(string(uListBytes)) != "site1_ftp" {
		t.Fatalf("expected site1_ftp in user_list whitelist, got %q", string(uListBytes))
	}
	perUserBytes, _ := os.ReadFile(filepath.Join(mod.userConfigDir(), "site1_ftp"))
	if !strings.Contains(string(perUserBytes), "write_enable=YES") {
		t.Fatalf("expected write_enable=YES in per-user config:\n%s", string(perUserBytes))
	}

	// 4. Switch user to read-only & disabled -> removed from whitelist immediately
	updRec := doReq("PUT", fmt.Sprintf("/api/v1/nodes/local/ftp/users/%d", createData.Item.ID), map[string]any{
		"root_dir": siteDir,
		"writable": false,
		"enabled":  false,
	})
	if updRec.Code != http.StatusOK {
		t.Fatalf("expected 200 on update user, got %d: %s", updRec.Code, updRec.Body.String())
	}
	uListAfter, _ := os.ReadFile(mod.userListPath())
	if strings.Contains(string(uListAfter), "site1_ftp") {
		t.Fatalf("disabled FTP user must be removed from user_list whitelist, got %q", string(uListAfter))
	}
	perUserAfter, _ := os.ReadFile(filepath.Join(mod.userConfigDir(), "site1_ftp"))
	if !strings.Contains(string(perUserAfter), "write_enable=NO") {
		t.Fatalf("expected write_enable=NO after read-only update:\n%s", string(perUserAfter))
	}

	// 5. Delete user & uninstall FTP plugin
	delRec := doReq("DELETE", fmt.Sprintf("/api/v1/nodes/local/ftp/users/%d", createData.Item.ID), nil)
	if delRec.Code != http.StatusOK {
		t.Fatalf("expected 200 on delete user, got %d", delRec.Code)
	}
	uninstRec := doReq("DELETE", "/api/v1/nodes/local/ftp", nil)
	if uninstRec.Code != http.StatusAccepted {
		t.Fatalf("expected 202 on uninstall, got %d", uninstRec.Code)
	}
	_ = json.Unmarshal(uninstRec.Body.Bytes(), &taskResp)
	waitTaskDone(taskResp.TaskID)

	if IsInstalled(context.Background(), plat, st) {
		t.Fatal("expected FTP IsInstalled == false after uninstall")
	}
}
