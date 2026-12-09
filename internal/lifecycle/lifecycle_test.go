package lifecycle

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"io"
	"log/slog"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"net/http"

	"github.com/NotPeppa/ZeroPanel/internal/config"
	cronMod "github.com/NotPeppa/ZeroPanel/internal/module/cron"
	"github.com/NotPeppa/ZeroPanel/internal/security"
	"github.com/NotPeppa/ZeroPanel/internal/store"
	"github.com/NotPeppa/ZeroPanel/internal/system/platform"
)

type roundTripFunc func(*http.Request) (*http.Response, error)

func (f roundTripFunc) RoundTrip(r *http.Request) (*http.Response, error) { return f(r) }

func setupLifecycleEnv(t *testing.T) (string, *config.Config) {
	t.Helper()
	tmp := t.TempDir()
	cfg, err := config.Default()
	if err != nil {
		t.Fatal(err)
	}
	cfg.Server.TLSMode = "off"
	cfg.Paths.DataDir = filepath.Join(tmp, "data")
	cfg.Paths.LogDir = filepath.Join(tmp, "log")
	cfg.Paths.RunDir = filepath.Join(tmp, "run")
	_ = os.MkdirAll(cfg.Paths.DataDir, 0o700)
	_ = os.MkdirAll(cfg.Paths.LogDir, 0o750)
	_ = os.MkdirAll(cfg.Paths.RunDir, 0o750)

	cfgPath := filepath.Join(tmp, "zeropanel", "config.toml")
	if err := cfg.Save(cfgPath); err != nil {
		t.Fatal(err)
	}
	if _, err := security.LoadOrCreateSecretKey(cfg.SecretKeyPath()); err != nil {
		t.Fatal(err)
	}
	if _, err := security.LoadOrCreateIdentityKey(cfg.IdentityKeyPath()); err != nil {
		t.Fatal(err)
	}
	st, err := store.Open(cfg.DBPath())
	if err != nil {
		t.Fatal(err)
	}
	_ = st.Close()
	return cfgPath, cfg
}

func TestEncryptedBackupRestoreAndFullReconcile(t *testing.T) {
	ctx := context.Background()
	cfgPath, cfg := setupLifecycleEnv(t)
	plat := platform.Detect(slog.New(slog.NewTextHandler(io.Discard, nil)))

	// Seed site, setting, and website SSL certificate file
	st, err := store.Open(cfg.DBPath())
	if err != nil {
		t.Fatal(err)
	}
	_ = st.SetSetting(ctx, "marker_key", "snapshot_v1")
	siteRoot := filepath.Join(cfg.Paths.DataDir, "www", "alpha.example.com")
	_ = os.MkdirAll(siteRoot, 0o750)
	_, err = st.CreateSite(ctx, &store.Site{
		Name:       "Alpha",
		Domains:    []string{"alpha.example.com"},
		SiteType:   "static",
		RootDir:    siteRoot,
		IndexFiles: "index.html",
		Enabled:    true,
	})
	if err != nil {
		t.Fatal(err)
	}
	_ = st.Close()

	siteCertFile := filepath.Join(cfg.Paths.DataDir, "certs", "1", "fullchain.pem")
	_ = os.MkdirAll(filepath.Dir(siteCertFile), 0o700)
	_ = os.WriteFile(siteCertFile, []byte("FAKE-CERT-PEM-DATA"), 0o644)

	// Create password-encrypted backup
	info, err := CreateBackup(ctx, cfgPath, "StrongBackup#2026", 5)
	if err != nil {
		t.Fatalf("CreateBackup failed: %v", err)
	}
	if !info.Encrypted || !strings.HasSuffix(info.Name, ".tar.gz.enc") {
		t.Fatalf("expected encrypted .tar.gz.enc backup, got %+v", info)
	}

	// Mutate live DB & delete site cert + rendered nginx conf
	st2, err := store.Open(cfg.DBPath())
	if err != nil {
		t.Fatal(err)
	}
	_ = st2.SetSetting(ctx, "marker_key", "corrupted_after_backup")
	_ = st2.Close()
	_ = os.Remove(siteCertFile)
	renderedNginxConf := filepath.Join(cfg.Paths.DataDir, "webserver", "nginx", "sites", "1.conf")
	_ = os.Remove(renderedNginxConf)

	// Missing or wrong password must fail without touching live DB
	if err := RestoreBackup(ctx, plat, cfgPath, info.Path, "", false); !errors.Is(err, ErrBackupPasswordRequired) {
		t.Fatalf("expected ErrBackupPasswordRequired, got %v", err)
	}
	if err := RestoreBackup(ctx, plat, cfgPath, info.Path, "WrongPass", false); !errors.Is(err, ErrBackupDecryptFailed) {
		t.Fatalf("expected ErrBackupDecryptFailed, got %v", err)
	}

	// Valid password restores DB, website certs, AND re-renders Nginx + Cron configs (§10.6)
	if err := RestoreBackup(ctx, plat, cfgPath, info.Path, "StrongBackup#2026", false); err != nil {
		t.Fatalf("RestoreBackup failed: %v", err)
	}

	stRestored, err := store.Open(cfg.DBPath())
	if err != nil {
		t.Fatal(err)
	}
	defer stRestored.Close()
	gotMarker, _ := stRestored.GetSetting(ctx, "marker_key")
	if gotMarker != "snapshot_v1" {
		t.Fatalf("marker_key after restore = %q, want snapshot_v1", gotMarker)
	}
	certRaw, err := os.ReadFile(siteCertFile)
	if err != nil || string(certRaw) != "FAKE-CERT-PEM-DATA" {
		t.Fatalf("website SSL cert was not restored: err=%v data=%q", err, string(certRaw))
	}
	ngRaw, err := os.ReadFile(renderedNginxConf)
	if err != nil || !strings.Contains(string(ngRaw), "alpha.example.com") {
		t.Fatalf("expected ReconcileAllConfigs to re-render nginx site config after restore: err=%v", err)
	}
}

func TestExecuteUpgradeSignatureAutoRollbackAndManualRollback(t *testing.T) {
	ctx := context.Background()
	cfgPath, cfg := setupLifecycleEnv(t)
	plat := platform.Detect(slog.New(slog.NewTextHandler(io.Discard, nil)))

	targetBin := filepath.Join(filepath.Dir(cfgPath), "zp-bin")
	if err := os.WriteFile(targetBin, []byte("binary-v0.1.0"), 0o755); err != nil {
		t.Fatal(err)
	}

	st, err := store.Open(cfg.DBPath())
	if err != nil {
		t.Fatal(err)
	}
	_ = st.SetSetting(ctx, "db_generation", "gen_v010")
	_ = st.Close()

	pubKey, keyID, privKey, err := security.GenerateMinisignKeyPair()
	if err != nil {
		t.Fatal(err)
	}
	newBinPayload := []byte("binary-v0.2.0-verified")
	sum := sha256.Sum256(newBinPayload)
	newBinSHA := hex.EncodeToString(sum[:])
	validSig, err := security.SignMinisign(newBinPayload, keyID, privKey, "zp v0.2.0")
	if err != nil {
		t.Fatal(err)
	}

	mockHTTP := &http.Client{
		Transport: roundTripFunc(func(r *http.Request) (*http.Response, error) {
			return &http.Response{
				StatusCode: http.StatusOK,
				Body:       io.NopCloser(bytes.NewReader(newBinPayload)),
				Header:     make(http.Header),
			}, nil
		}),
	}

	// 1. Invalid Minisign signature -> strictly rejected before touching targetBin (§10.5)
	otherPub, _, _, _ := security.GenerateMinisignKeyPair()
	err = ExecuteUpgrade(ctx, plat, UpgradeSpec{
		ConfigPath:     cfgPath,
		TargetBinPath:  targetBin,
		TargetVersion:  "0.2.0",
		DownloadURL:    "https://mock.local/zp-0.2.0",
		ExpectedSHA256: newBinSHA,
		Minisig:        validSig,
		PubKey:         otherPub,
	}, UpgradeHooks{HTTPClient: mockHTTP})
	if !errors.Is(err, ErrSignatureInvalid) {
		t.Fatalf("expected ErrSignatureInvalid, got %v", err)
	}
	// 1b. Downgrade / version-mismatch attack: valid v0.2.0 signature replayed as v0.9.9 must be rejected
	err = ExecuteUpgrade(ctx, plat, UpgradeSpec{
		ConfigPath:     cfgPath,
		TargetBinPath:  targetBin,
		TargetVersion:  "0.9.9",
		DownloadURL:    "https://mock.local/zp-0.9.9",
		ExpectedSHA256: newBinSHA,
		Minisig:        validSig,
		PubKey:         pubKey,
	}, UpgradeHooks{HTTPClient: mockHTTP})
	if !errors.Is(err, ErrSignatureInvalid) {
		t.Fatalf("expected ErrSignatureInvalid on version-mismatched trusted comment, got %v", err)
	}
	// 1c. Explicit PubKey with missing Minisign signature must be rejected
	err = ExecuteUpgrade(ctx, plat, UpgradeSpec{
		ConfigPath:     cfgPath,
		TargetBinPath:  targetBin,
		TargetVersion:  "0.2.0",
		DownloadURL:    "https://mock.local/zp-0.2.0",
		ExpectedSHA256: newBinSHA,
		PubKey:         pubKey,
	}, UpgradeHooks{HTTPClient: mockHTTP})
	if !errors.Is(err, ErrSignatureInvalid) {
		t.Fatalf("expected ErrSignatureInvalid when explicit PubKey has empty Minisig, got %v", err)
	}
	// 1d. Prefix/substring collision in trusted comment ("ZeroPanel v0.1.10" MUST NOT match target "0.1.1")
	if trustedCommentMatchesVersion("ZeroPanel v0.1.10", "0.1.1") {
		t.Fatal("trustedCommentMatchesVersion must not allow substring prefix match 0.1.1 inside v0.1.10")
	}
	if !trustedCommentMatchesVersion("ZeroPanel v0.1.10", "0.1.10") {
		t.Fatal("trustedCommentMatchesVersion should match exact version token 0.1.10")
	}
	// 1e. Downgrade attack (target < current version) must be blocked by default
	err = ExecuteUpgrade(ctx, plat, UpgradeSpec{
		ConfigPath:     cfgPath,
		TargetBinPath:  targetBin,
		TargetVersion:  "0.0.1",
		DownloadURL:    "https://mock.local/zp-0.0.1",
		ExpectedSHA256: newBinSHA,
		Minisig:        validSig,
		PubKey:         pubKey,
	}, UpgradeHooks{HTTPClient: mockHTTP})
	if !errors.Is(err, ErrDowngradeBlocked) {
		t.Fatalf("expected ErrDowngradeBlocked when downgrading below current version, got %v", err)
	}
	curBytes, _ := os.ReadFile(targetBin)
	if string(curBytes) != "binary-v0.1.0" {
		t.Fatalf("binary modified despite invalid signature: %q", string(curBytes))
	}

	// 2. Post-restart health check fails -> automatic rollback of BOTH binary and pre-upgrade DB (§10.5)
	restarts := 0
	err = ExecuteUpgrade(ctx, plat, UpgradeSpec{
		ConfigPath:     cfgPath,
		TargetBinPath:  targetBin,
		TargetVersion:  "0.2.0",
		DownloadURL:    "https://mock.local/zp-0.2.0",
		ExpectedSHA256: newBinSHA,
		Minisig:        validSig,
		PubKey:         pubKey,
		Actor:          "admin",
	}, UpgradeHooks{
		HTTPClient:    mockHTTP,
		HealthTimeout: 200 * time.Millisecond,
		RestartService: func() error {
			restarts++
			if restarts == 1 {
				// Simulate new binary migrating/mutating SQLite before failing health check
				if db, oErr := store.Open(cfg.DBPath()); oErr == nil {
					_ = db.SetSetting(ctx, "db_generation", "mutated_by_broken_v020")
					_ = db.Close()
				}
			}
			return nil
		},
		WaitHealthyFunc: func(context.Context) error {
			return errors.New("core.sock failed to become ready")
		},
	})
	if !errors.Is(err, ErrUpgradeRolledBack) {
		t.Fatalf("expected ErrUpgradeRolledBack on health failure, got %v", err)
	}
	afterFailBin, _ := os.ReadFile(targetBin)
	if string(afterFailBin) != "binary-v0.1.0" {
		t.Fatalf("expected binary auto-rolled back to binary-v0.1.0, got %q", string(afterFailBin))
	}
	dbAfterFail, _ := store.Open(cfg.DBPath())
	genAfterFail, _ := dbAfterFail.GetSetting(ctx, "db_generation")
	_ = dbAfterFail.Close()
	if genAfterFail != "gen_v010" {
		t.Fatalf("expected SQLite DB auto-rolled back to gen_v010, got %q", genAfterFail)
	}

	// 3. Healthy upgrade succeeds -> manual RollbackPreviousVersion restores v0.1.0
	err = ExecuteUpgrade(ctx, plat, UpgradeSpec{
		ConfigPath:     cfgPath,
		TargetBinPath:  targetBin,
		TargetVersion:  "0.2.0",
		DownloadURL:    "https://mock.local/zp-0.2.0",
		ExpectedSHA256: newBinSHA,
		Minisig:        validSig,
		PubKey:         pubKey,
		Actor:          "admin",
	}, UpgradeHooks{
		HTTPClient:      mockHTTP,
		RestartService:  func() error { return nil },
		WaitHealthyFunc: func(context.Context) error { return nil },
	})
	if err != nil {
		t.Fatalf("healthy ExecuteUpgrade failed: %v", err)
	}
	upgradedBin, _ := os.ReadFile(targetBin)
	if string(upgradedBin) != string(newBinPayload) {
		t.Fatalf("expected upgraded binary payload, got %q", string(upgradedBin))
	}

	meta, err := RollbackPreviousVersion(ctx, plat, cfgPath, "admin", UpgradeHooks{
		RestartService: func() error { return nil },
	})
	if err != nil {
		t.Fatalf("RollbackPreviousVersion failed: %v", err)
	}
	if meta.PreviousVersion == "" {
		t.Fatalf("expected PreviousVersion in rollback meta, got %+v", meta)
	}
	rolledBackBin, _ := os.ReadFile(targetBin)
	if string(rolledBackBin) != "binary-v0.1.0" {
		t.Fatalf("expected manual rollback to restore binary-v0.1.0, got %q", string(rolledBackBin))
	}

	// 4. Zero-config unsigned mode: non-HTTPS remote URL must be rejected, mismatched SHA-256 rejected, and valid HTTPS + SHA-256 accepted
	err = ExecuteUpgrade(ctx, plat, UpgradeSpec{
		ConfigPath:     cfgPath,
		TargetBinPath:  targetBin,
		TargetVersion:  "0.2.1",
		DownloadURL:    "http://insecure.example.com/zp-0.2.1",
		ExpectedSHA256: newBinSHA,
	}, UpgradeHooks{HTTPClient: mockHTTP})
	if !errors.Is(err, ErrInsecureDownloadURL) {
		t.Fatalf("expected ErrInsecureDownloadURL on plain HTTP unsigned upgrade, got %v", err)
	}

	err = ExecuteUpgrade(ctx, plat, UpgradeSpec{
		ConfigPath:     cfgPath,
		TargetBinPath:  targetBin,
		TargetVersion:  "0.2.1",
		DownloadURL:    "https://github.com/NotPeppa/ZeroPanel/releases/download/v0.2.1/zp-linux-amd64",
		ExpectedSHA256: "0000000000000000000000000000000000000000000000000000000000000000",
	}, UpgradeHooks{HTTPClient: mockHTTP})
	if !errors.Is(err, ErrHashMismatch) {
		t.Fatalf("expected ErrHashMismatch on wrong SHA-256, got %v", err)
	}

	err = ExecuteUpgrade(ctx, plat, UpgradeSpec{
		ConfigPath:     cfgPath,
		TargetBinPath:  targetBin,
		TargetVersion:  "0.2.1",
		DownloadURL:    "https://github.com/NotPeppa/ZeroPanel/releases/download/v0.2.1/zp-linux-amd64",
		ExpectedSHA256: newBinSHA,
		Actor:          "admin",
	}, UpgradeHooks{
		HTTPClient:      mockHTTP,
		RestartService:  func() error { return nil },
		WaitHealthyFunc: func(context.Context) error { return nil },
	})
	if err != nil {
		t.Fatalf("expected valid HTTPS + SHA-256 unsigned upgrade to succeed, got %v", err)
	}
	unsignedUpgraded, _ := os.ReadFile(targetBin)
	if string(unsignedUpgraded) != string(newBinPayload) {
		t.Fatalf("expected binary upgraded via HTTPS + SHA-256, got %q", string(unsignedUpgraded))
	}
}

func TestUninstallPreservesSitesAndHandlesCronModes(t *testing.T) {
	ctx := context.Background()
	cfgPath, cfg := setupLifecycleEnv(t)
	plat := platform.Detect(slog.New(slog.NewTextHandler(io.Discard, nil)))

	// Create cron job & sync crontab + deployed website directory outside panel purge
	siteDir := filepath.Join(t.TempDir(), "var-www", "live-shop.com")
	_ = os.MkdirAll(siteDir, 0o755)
	siteIndex := filepath.Join(siteDir, "index.html")
	_ = os.WriteFile(siteIndex, []byte("<h1>Live Business Site</h1>"), 0o644)

	st, err := store.Open(cfg.DBPath())
	if err != nil {
		t.Fatal(err)
	}
	_, _ = st.CreateCronJob(ctx, &store.CronJob{
		Name:       "Nightly Sync",
		Schedule:   "0 4 * * *",
		Command:    "/usr/local/bin/sync.sh",
		RunUser:    "root",
		TimeoutSec: 300,
		Enabled:    true,
	})
	_ = cronMod.SyncSystemCron(ctx, plat, cfgPath, cfg, st)
	_ = st.Close()

	cronFile := filepath.Join(cfg.Paths.DataDir, "cron", "zeropanel.crontab")

	// 1. Default uninstall (Purge=false, CronMode=comment): comments out cron jobs & preserves DataDir + website!
	if err := UninstallPanel(ctx, plat, UninstallOptions{
		ConfigPath: cfgPath,
		Purge:      false,
		CronMode:   CronCommentOut,
	}); err != nil {
		t.Fatalf("UninstallPanel(comment) failed: %v", err)
	}
	cronBytes, err := os.ReadFile(cronFile)
	if err != nil || !strings.Contains(string(cronBytes), "# [disabled on zeropanel uninstall]") {
		t.Fatalf("expected cron lines commented out on uninstall, got err=%v:\n%s", err, string(cronBytes))
	}
	if _, err := os.Stat(cfg.DBPath()); err != nil {
		t.Fatalf("default uninstall without --purge must preserve panel.db: %v", err)
	}
	if _, err := os.Stat(siteIndex); err != nil {
		t.Fatalf("uninstall must NEVER touch deployed website files: %v", err)
	}

	// 2. Purge uninstall: deletes DataDir/config while still keeping deployed website untouched
	if err := UninstallPanel(ctx, plat, UninstallOptions{
		ConfigPath: cfgPath,
		Purge:      true,
		CronMode:   CronDelete,
	}); err != nil {
		t.Fatalf("UninstallPanel(purge) failed: %v", err)
	}
	if _, err := os.Stat(cfg.Paths.DataDir); !os.IsNotExist(err) {
		t.Fatalf("expected DataDir removed with Purge=true")
	}
	if _, err := os.Stat(siteIndex); err != nil {
		t.Fatalf("even --purge must NEVER touch deployed website files: %v", err)
	}
}

func TestUninstallOptionalWorkloadCleanupAndPathSafety(t *testing.T) {
	ctx := context.Background()
	cfgPath, cfg := setupLifecycleEnv(t)
	plat := platform.Detect(slog.New(slog.NewTextHandler(io.Discard, nil)))

	extRoot := t.TempDir()
	siteDir := filepath.Join(extRoot, "var-www", "cleanup-shop.com")
	if err := os.MkdirAll(siteDir, 0o755); err != nil {
		t.Fatal(err)
	}
	siteIndex := filepath.Join(siteDir, "index.html")
	_ = os.WriteFile(siteIndex, []byte("<h1>Decommission Site</h1>"), 0o644)

	nginxSitesDir := filepath.Join(cfg.Paths.DataDir, "webserver", "nginx", "sites")
	_ = os.MkdirAll(nginxSitesDir, 0o755)
	nginxMain := filepath.Join(cfg.Paths.DataDir, "webserver", "nginx", "nginx.conf")
	_ = os.WriteFile(nginxMain, []byte("http {\n    # managed by zeropanel\n    include /etc/nginx/zeropanel/sites/*.conf;\n}\n"), 0o644)

	managedJdkHome := filepath.Join(cfg.Paths.DataDir, "runtimes", "java", "temurin-21")
	_ = os.MkdirAll(filepath.Join(managedJdkHome, "bin"), 0o755)
	_ = os.WriteFile(filepath.Join(managedJdkHome, "bin", "java"), []byte("#!/bin/sh\n"), 0o755)

	customUserJdkHome := filepath.Join(extRoot, "sdkman", "java", "current")
	_ = os.MkdirAll(filepath.Join(customUserJdkHome, "bin"), 0o755)
	customJavaBin := filepath.Join(customUserJdkHome, "bin", "java")
	_ = os.WriteFile(customJavaBin, []byte("#!/bin/sh\n"), 0o755)

	dbDataDir := filepath.Join(extRoot, "var-lib", "mysql")
	_ = os.MkdirAll(dbDataDir, 0o755)
	dbMarker := filepath.Join(dbDataDir, "ibdata1")
	_ = os.WriteFile(dbMarker, []byte("innodb-tablespace"), 0o600)

	appCfg := filepath.Join(cfg.Paths.DataDir, "apps", "mysql", "99-zeropanel.cnf")
	_ = os.MkdirAll(filepath.Dir(appCfg), 0o755)
	_ = os.WriteFile(appCfg, []byte("[mysqld]\nport=3306\n"), 0o640)

	// Path safety guard checks: shallow paths, system dirs, cwd, and DataDir must NEVER be allowed
	cwd, _ := os.Getwd()
	for _, unsafePath := range []string{"/", "/tmp", "/etc/nginx/conf.d", cwd, filepath.Dir(cwd), cfg.Paths.DataDir} {
		if IsSafeManagedDirToDelete(unsafePath, cfg, cfgPath) {
			t.Fatalf("expected IsSafeManagedDirToDelete(%q) == false", unsafePath)
		}
	}
	if !IsSafeManagedDirToDelete(siteDir, cfg, cfgPath) {
		t.Fatalf("expected IsSafeManagedDirToDelete(%q) == true", siteDir)
	}

	st, err := store.Open(cfg.DBPath())
	if err != nil {
		t.Fatal(err)
	}
	createdSite, err := st.CreateSite(ctx, &store.Site{
		Name:     "cleanup-shop.com",
		Domains:  []string{"cleanup-shop.com"},
		SiteType: "java",
		RootDir:  siteDir,
		AppPort:  18080,
		Enabled:  true,
	})
	if err != nil {
		t.Fatal(err)
	}
	_ = os.WriteFile(filepath.Join(nginxSitesDir, "1.conf"), []byte("server {}"), 0o644)
	_ = st.UpsertLanguageRuntime(ctx, &store.LanguageRuntime{
		ID:         "temurin-21",
		Lang:       "java",
		Name:       "Eclipse Temurin 21",
		Version:    "21.0.5",
		Source:     "adoptium",
		HomeDir:    managedJdkHome,
		BinaryPath: filepath.Join(managedJdkHome, "bin", "java"),
	})
	_ = st.UpsertLanguageRuntime(ctx, &store.LanguageRuntime{
		ID:         "custom-java-sdkman",
		Lang:       "java",
		Name:       "User SDKMAN JDK",
		Version:    "17.0.12",
		Source:     "custom",
		HomeDir:    customUserJdkHome,
		BinaryPath: customJavaBin,
	})
	_ = st.UpsertApp(ctx, &store.AppRecord{
		ID:            "mysql",
		Name:          "MySQL",
		Category:      "database",
		RecipeVersion: "8.4",
		InstallType:   "pkg",
		Packages:      []string{"mysql-server"},
		ServiceName:   "mysql",
		ConfigPath:    appCfg,
		DataDir:       dbDataDir,
		Status:        "installed",
	})
	_ = st.Close()
	_ = createdSite

	// Phase 1: RemoveApps=true with PurgeAppData=false -> removes app config/record, keeps dbDataDir & siteDir intact
	if err := UninstallPanel(ctx, plat, UninstallOptions{
		ConfigPath:   cfgPath,
		Purge:        false,
		RemoveApps:   true,
		PurgeAppData: false,
	}); err != nil {
		t.Fatalf("UninstallPanel(RemoveApps without PurgeAppData) failed: %v", err)
	}
	if _, err := os.Stat(appCfg); !os.IsNotExist(err) {
		t.Fatalf("expected managed app config %s removed when RemoveApps=true", appCfg)
	}
	if _, err := os.Stat(dbMarker); err != nil {
		t.Fatalf("expected database DataDir preserved when PurgeAppData=false: %v", err)
	}
	if _, err := os.Stat(siteIndex); err != nil {
		t.Fatalf("expected site RootDir preserved when RemoveSites=false: %v", err)
	}

	// Re-register mysql app so Phase 2 tests full PurgeAppData + RemoveSites + RemoveWebRuntimes
	st2, err := store.Open(cfg.DBPath())
	if err != nil {
		t.Fatal(err)
	}
	_ = st2.UpsertApp(ctx, &store.AppRecord{
		ID:          "mysql",
		Name:        "MySQL",
		Category:    "database",
		InstallType: "pkg",
		DataDir:     dbDataDir,
		Status:      "installed",
	})
	_ = st2.Close()

	// Phase 2: Full opt-in cleanup (RemoveSites + RemoveWebRuntimes + RemoveApps + PurgeAppData + Purge)
	if err := UninstallPanel(ctx, plat, UninstallOptions{
		ConfigPath:        cfgPath,
		Purge:             true,
		CronMode:          CronDelete,
		RemoveSites:       true,
		RemoveWebRuntimes: true,
		RemoveApps:        true,
		PurgeAppData:      true,
	}); err != nil {
		t.Fatalf("UninstallPanel(full cleanup) failed: %v", err)
	}

	if _, err := os.Stat(siteDir); !os.IsNotExist(err) {
		t.Fatalf("expected managed siteDir %s deleted when RemoveSites=true", siteDir)
	}
	if _, err := os.Stat(dbDataDir); !os.IsNotExist(err) {
		t.Fatalf("expected database DataDir %s deleted when PurgeAppData=true", dbDataDir)
	}
	if _, err := os.Stat(managedJdkHome); !os.IsNotExist(err) {
		t.Fatalf("expected managed Adoptium JDK dir removed when RemoveWebRuntimes=true")
	}
	// Crucial safety invariant: user-imported custom runtime directory must NEVER be deleted!
	if _, err := os.Stat(customJavaBin); err != nil {
		t.Fatalf("custom user runtime %s must NEVER be deleted on panel uninstall: %v", customJavaBin, err)
	}
}

func TestBuildUninstallCLIArgsAndSymlinkBinaryCleanup(t *testing.T) {
	args := BuildUninstallCLIArgs(UninstallOptions{
		ConfigPath:        "/etc/zeropanel/config.toml",
		Purge:             true,
		CronMode:          CronDelete,
		RemoveSites:       true,
		RemoveWebRuntimes: true,
		RemoveApps:        true,
		PurgeAppData:      true,
	})
	joined := strings.Join(args, " ")
	for _, flagStr := range []string{
		"uninstall -y",
		"--config /etc/zeropanel/config.toml",
		"--purge",
		"--cron delete",
		"--remove-sites",
		"--remove-runtimes",
		"--remove-apps",
		"--purge-app-data",
	} {
		if !strings.Contains(joined, flagStr) {
			t.Fatalf("BuildUninstallCLIArgs missing %q in %q", flagStr, joined)
		}
	}

	// Verify symlink + real binary + .prev backup are all removed cleanly
	binDir := t.TempDir()
	realBin := filepath.Join(binDir, "zp")
	prevBin := filepath.Join(binDir, "zp.prev")
	symBin := filepath.Join(binDir, "zp-link")

	if err := os.WriteFile(realBin, []byte("bin"), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(prevBin, []byte("prev"), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(realBin, symBin); err != nil {
		t.Fatal(err)
	}

	removePanelBinaries(symBin, false)

	for _, p := range []string{symBin, realBin, prevBin} {
		if _, err := os.Lstat(p); !os.IsNotExist(err) {
			t.Fatalf("expected %s removed, got err=%v", p, err)
		}
	}
}

func TestCompareSemVerPrerelease(t *testing.T) {
	for _, tc := range []struct {
		a, b string
		want int
	}{
		{"v0.2.0-beta.10", "0.2.0-beta.2", 1},
		{"0.2.0-beta.2", "0.2.0-beta.10", -1},
		{"0.2.0-beta.1", "0.2.0-beta.rc", -1},
		{"0.2.0-beta", "0.2.0-beta.1", -1},
		{"0.2.0-beta.10", "0.2.0", -1},
		{"0.2.0+build.1", "V0.2.0+build.2", 0},
	} {
		if got, ok := CompareSemVer(tc.a, tc.b); !ok || got != tc.want {
			t.Errorf("CompareSemVer(%q, %q) = %d, %t; want %d, true", tc.a, tc.b, got, ok, tc.want)
		}
	}
	if trustedCommentMatchesVersion("ZeroPanel v0.2.0-Beta.10", "0.2.0-beta.10") {
		t.Fatal("accepted a trusted version token with a different prerelease")
	}
}
