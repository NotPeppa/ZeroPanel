package cli

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"encoding/base64"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/NotPeppa/ZeroPanel/internal/config"
	"github.com/NotPeppa/ZeroPanel/internal/node"
	"github.com/NotPeppa/ZeroPanel/internal/security"
)

func TestSetupMenuRenderAndOfflineActions(t *testing.T) {
	ctx := context.Background()
	tmp := t.TempDir()
	cfgPath := filepath.Join(tmp, "etc", "config.toml")

	var buf bytes.Buffer
	acts := NewActions(cfgPath, &buf)

	res, err := acts.RunSetup(ctx, SetupOptions{
		ConfigPath: cfgPath,
		Port:       19800,
		Entry:      "/testentry99",
		AdminUser:  "admin",
		DataDir:    filepath.Join(tmp, "data"),
		LogDir:     filepath.Join(tmp, "log"),
		RunDir:     filepath.Join(tmp, "run"),
		DevMode:    true,
	})
	if err != nil {
		t.Fatalf("RunSetup: %v", err)
	}
	if res.Port != 19800 || res.Entry != "/testentry99" || res.AdminPassword == "" {
		t.Fatalf("unexpected setup result: %+v", res)
	}

	st, err := acts.InspectState(ctx)
	if err != nil {
		t.Fatalf("InspectState: %v", err)
	}
	var menuBuf bytes.Buffer
	RenderMenuBanner(&menuBuf, st, false)
	menuOut := menuBuf.String()
	for _, mustHave := range []string{"(1)", "(8)", "(14)", "(99)", "启动面板", "修改面板端口", "卸载面板"} {
		if !strings.Contains(menuOut, mustHave) {
			t.Fatalf("menu output missing %q:\n%s", mustHave, menuOut)
		}
	}

	// Offline password reset & username update
	newPW, err := acts.ResetPassword(ctx, "")
	if err != nil || len(newPW) < 12 {
		t.Fatalf("ResetPassword failed: pw=%q err=%v", newPW, err)
	}
	if err := acts.ChangeUsername(ctx, "superadmin"); err != nil {
		t.Fatalf("ChangeUsername: %v", err)
	}
	st2, err := acts.InspectState(ctx)
	if err != nil || st2.AdminUsername != "superadmin" {
		t.Fatalf("expected updated username superadmin, got %+v (err=%v)", st2, err)
	}

	// Safe mode toggle
	on, url, err := acts.SetSafeMode(ctx, nil)
	if err != nil || !on || !strings.Contains(url, "127.0.0.1:19800") {
		t.Fatalf("SetSafeMode failed: on=%v url=%s err=%v", on, url, err)
	}

	// Backup creation
	archivePath, err := acts.Backup(ctx)
	if err != nil {
		t.Fatalf("Backup: %v", err)
	}
	if info, err := os.Stat(archivePath); err != nil || info.Size() == 0 {
		t.Fatalf("backup archive invalid: %v", err)
	}
}

func TestSetupRandomDefaultUsernameAndInteractiveWizard(t *testing.T) {
	ctx := context.Background()

	// 1. Silent (-y) setup with empty AdminUser generates random `zp_xxxxxx` username instead of predictable `admin`
	tmpSilent := t.TempDir()
	var silentOut bytes.Buffer
	actsSilent := NewActions(filepath.Join(tmpSilent, "etc", "config.toml"), &silentOut)
	resSilent, err := actsSilent.RunSetup(ctx, SetupOptions{
		ConfigPath: filepath.Join(tmpSilent, "etc", "config.toml"),
		Port:       19821,
		DataDir:    filepath.Join(tmpSilent, "data"),
		LogDir:     filepath.Join(tmpSilent, "log"),
		RunDir:     filepath.Join(tmpSilent, "run"),
		AssumeYes:  true,
		DevMode:    true,
	})
	if err != nil {
		t.Fatalf("silent RunSetup failed: %v", err)
	}
	if !strings.HasPrefix(resSilent.AdminUsername, "zp_") || resSilent.AdminUsername == "admin" {
		t.Fatalf("expected random zp_xxxxxx default username, got %q", resSilent.AdminUsername)
	}

	// 2. Interactive wizard prompts for dataDir, port (re-prompts invalid 99999), entry (re-prompts /ab), username & custom password (masked in summary)
	tmpWiz := t.TempDir()
	wizDataDir := filepath.Join(tmpWiz, "custom-data")
	wizardInput := strings.Join([]string{
		wizDataDir,          // 1. Data directory
		"99999",             // 2a. Invalid port -> should re-prompt
		"19822",             // 2b. Valid free port
		"/ab",               // 3a. Too-short entry -> should re-prompt
		"mycustom88",        // 3b. Valid entry -> normalized to /mycustom88
		"thek_ops",          // 4. Custom admin username
		"short",             // 5a. Password < 8 chars -> should re-prompt
		"MyCustomPass#2026", // 5b. Valid custom password
	}, "\n") + "\n"

	var wizOut bytes.Buffer
	actsWiz := NewActions(filepath.Join(tmpWiz, "etc", "config.toml"), &wizOut)
	resWiz, err := actsWiz.RunSetup(ctx, SetupOptions{
		ConfigPath:  filepath.Join(tmpWiz, "etc", "config.toml"),
		LogDir:      filepath.Join(tmpWiz, "log"),
		RunDir:      filepath.Join(tmpWiz, "run"),
		Interactive: true,
		PromptIn:    strings.NewReader(wizardInput),
		DevMode:     true,
	})
	if err != nil {
		t.Fatalf("interactive RunSetup failed: %v\noutput:\n%s", err, wizOut.String())
	}
	if resWiz.Port != 19822 || resWiz.Entry != "/mycustom88" || resWiz.AdminUsername != "thek_ops" || !resWiz.CustomPassword {
		t.Fatalf("unexpected interactive wizard result: %+v", resWiz)
	}
	if strings.Contains(wizOut.String(), "MyCustomPass#2026") {
		t.Fatalf("custom typed password must be masked in terminal summary output:\n%s", wizOut.String())
	}
}

type roundTripFunc func(*http.Request) (*http.Response, error)

func (f roundTripFunc) RoundTrip(r *http.Request) (*http.Response, error) {
	return f(r)
}

func TestBareMetalNodeJoinAutoBootstrapsAndEnrolls(t *testing.T) {
	ctx := context.Background()

	// 1. Verify Master CreateJoinTokenCLI outputs both bare-metal curl join command and existing-node zp join command
	tmpMaster := t.TempDir()
	masterCfgPath := filepath.Join(tmpMaster, "etc", "config.toml")
	var masterOut bytes.Buffer
	actsMaster := NewActions(masterCfgPath, &masterOut)
	if _, err := actsMaster.RunSetup(ctx, SetupOptions{
		ConfigPath: masterCfgPath,
		Port:       19831,
		DataDir:    filepath.Join(tmpMaster, "data"),
		LogDir:     filepath.Join(tmpMaster, "log"),
		RunDir:     filepath.Join(tmpMaster, "run"),
		AssumeYes:  true,
		DevMode:    true,
	}); err != nil {
		t.Fatalf("master RunSetup: %v", err)
	}
	joinSnippet, err := actsMaster.CreateJoinTokenCLI(ctx, "hk-baremetal-01")
	if err != nil {
		t.Fatalf("CreateJoinTokenCLI: %v", err)
	}
	if !strings.Contains(joinSnippet, "install.sh | sudo sh -s -- join ") || !strings.Contains(joinSnippet, "sudo zp node join ") {
		t.Fatalf("expected both bare-metal and existing-node join commands, got:\n%s", joinSnippet)
	}

	// 2. Mock Master /api/v1/nodes/enroll handler with real Cluster CA + Ed25519 identity pubkey
	masterCfg, err := config.Load(masterCfgPath)
	if err != nil {
		t.Fatalf("load master cfg: %v", err)
	}
	if strings.Contains(joinSnippet, masterCfg.Server.Entry) {
		t.Fatalf("CreateJoinTokenCLI must not expose Master admin safety entry %q in join commands:\n%s", masterCfg.Server.Entry, joinSnippet)
	}
	caCert, caKey, caPEM, err := node.EnsureClusterCA(masterCfg.ClusterCACertPath(), masterCfg.ClusterCAKeyPath())
	if err != nil {
		t.Fatalf("EnsureClusterCA: %v", err)
	}
	masterIDKey, err := security.LoadOrCreateIdentityKey(masterCfg.IdentityKeyPath())
	if err != nil {
		t.Fatalf("LoadOrCreateIdentityKey: %v", err)
	}
	masterPubB64 := base64.StdEncoding.EncodeToString(masterIDKey.Public().(ed25519.PublicKey))

	enrollHandler := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path != "/api/v1/nodes/enroll" || r.Header.Get(node.HeaderEnrollToken) != "test-one-time-token" {
			http.NotFound(w, r)
			return
		}
		var req node.EnrollRequest
		if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
			http.Error(w, err.Error(), http.StatusBadRequest)
			return
		}
		if req.Token != "test-one-time-token" {
			http.Error(w, "invalid token", http.StatusUnauthorized)
			return
		}
		signedCertPEM, _, err := node.SignAgentCSR([]byte(req.CSRPEM), "agent-baremetal-01", caCert, caKey)
		if err != nil {
			http.Error(w, err.Error(), http.StatusBadRequest)
			return
		}
		w.Header().Set("Content-Type", "application/json")
		_ = json.NewEncoder(w).Encode(node.EnrollResponse{
			NodeID:               "agent-baremetal-01",
			ProtocolVersion:      node.ProtocolVersion,
			ClientCertPEM:        string(signedCertPEM),
			CACertPEM:            string(caPEM),
			MasterIdentityPubB64: masterPubB64,
		})
	})
	mockClient := &http.Client{
		Transport: roundTripFunc(func(r *http.Request) (*http.Response, error) {
			rec := httptest.NewRecorder()
			enrollHandler.ServeHTTP(rec, r)
			return rec.Result(), nil
		}),
	}

	// 3. Brand-new bare-metal Agent directory (NO prior RunSetup!)
	tmpAgent := t.TempDir()
	agentCfgPath := filepath.Join(tmpAgent, "etc", "config.toml")
	var agentOut bytes.Buffer
	actsAgent := NewActions(agentCfgPath, &agentOut)

	enrollRes, err := actsAgent.NodeJoinWithOptions(ctx, NodeJoinOptions{
		MasterURL:   "https://master.example.test:9800",
		Token:       "test-one-time-token",
		InsecureTLS: true,
		DataDir:     filepath.Join(tmpAgent, "data"),
		LogDir:      filepath.Join(tmpAgent, "log"),
		RunDir:      filepath.Join(tmpAgent, "run"),
		DevMode:     true,
		HTTPClient:  mockClient,
	})
	if err != nil {
		t.Fatalf("bare-metal NodeJoinWithOptions failed: %v\noutput:\n%s", err, agentOut.String())
	}
	if enrollRes.NodeID != "agent-baremetal-01" {
		t.Fatalf("unexpected NodeID: %+v", enrollRes)
	}

	agentCfg, err := config.Load(agentCfgPath)
	if err != nil {
		t.Fatalf("load bootstrapped agent config: %v", err)
	}
	if agentCfg.Node.Role != "agent" || agentCfg.Node.ID != "agent-baremetal-01" {
		t.Fatalf("unexpected agent config node section: %+v", agentCfg.Node)
	}
	for _, mustExist := range []string{
		agentCfg.SecretKeyPath(),
		agentCfg.IdentityKeyPath(),
		agentCfg.DBPath(),
		agentCfg.AgentCertPath(),
		agentCfg.AgentKeyPath(),
		agentCfg.MasterCACertPath(),
		agentCfg.MasterIdentityPubPath(),
	} {
		if st, err := os.Stat(mustExist); err != nil || st.Size() == 0 {
			t.Fatalf("expected bootstrapped artifact %s to exist and be non-empty: err=%v", mustExist, err)
		}
	}

	// 4. Verify leaving cluster cleanly restores standalone mode with a valid local admin DB
	if err := actsAgent.NodeLeave(ctx); err != nil {
		t.Fatalf("NodeLeave failed: %v", err)
	}
	leftCfg, err := config.Load(agentCfgPath)
	if err != nil || leftCfg.Node.Role != "standalone" {
		t.Fatalf("expected standalone after leave, got %+v (err=%v)", leftCfg, err)
	}
	if pw, err := actsAgent.ResetPassword(ctx, ""); err != nil || len(pw) < 12 {
		t.Fatalf("expected fallback local admin user to support ResetPassword after NodeLeave: pw=%q err=%v", pw, err)
	}
}
