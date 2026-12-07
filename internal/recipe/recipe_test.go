package recipe

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"io"
	"log/slog"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/NotPeppa/ZeroPanel/internal/config"
	"github.com/NotPeppa/ZeroPanel/internal/security"
	"github.com/NotPeppa/ZeroPanel/internal/store"
	"github.com/NotPeppa/ZeroPanel/internal/system"
	"github.com/NotPeppa/ZeroPanel/internal/system/platform"
)

type rtFunc func(*http.Request) (*http.Response, error)

func (f rtFunc) RoundTrip(r *http.Request) (*http.Response, error) { return f(r) }

func TestLoadBuiltinCatalogPlatformMatchAndParams(t *testing.T) {
	catalog, err := LoadCatalog("")
	if err != nil {
		t.Fatalf("LoadCatalog failed: %v", err)
	}
	if len(catalog) < 5 {
		t.Fatalf("expected >= 5 builtin recipes, got %d", len(catalog))
	}

	redisRec, err := GetRecipe("", "redis")
	if err != nil {
		t.Fatal(err)
	}
	mysqlRec, err := GetRecipe("", "mysql")
	if err != nil {
		t.Fatal(err)
	}

	// 1. Alpine 3.20 matches Redis apk (/etc/redis.conf), marks Oracle MySQL unsupported with explanation (§14 & §16)
	alp := system.OSInfo{OS: "linux", Family: "alpine", Distro: "alpine", Version: "3.20", MajorVersion: 3}
	alpRedisSrc, reason := redisRec.MatchSource(alp, "all")
	if alpRedisSrc == nil || alpRedisSrc.ConfigPath != "/etc/redis.conf" {
		t.Fatalf("unexpected Alpine redis match: src=%+v reason=%q", alpRedisSrc, reason)
	}
	alpMySQLSrc, mysqlReason := mysqlRec.MatchSource(alp, "all")
	if alpMySQLSrc != nil || !strings.Contains(mysqlReason, "MariaDB") {
		t.Fatalf("expected Oracle MySQL unsupported on Alpine with MariaDB hint, got src=%+v reason=%q", alpMySQLSrc, mysqlReason)
	}

	// 2. Rocky 9 matches RHEL >= 8 source
	rocky := system.OSInfo{OS: "linux", Family: "rhel", Distro: "rocky", Version: "9.4", MajorVersion: 9}
	rockyRedisSrc, _ := redisRec.MatchSource(rocky, "all")
	if rockyRedisSrc == nil || rockyRedisSrc.ConfigPath != "/etc/redis/redis.conf" {
		t.Fatalf("unexpected Rocky 9 redis match: %+v", rockyRedisSrc)
	}

	// 3. Debian 12 matches Debian source (redis-server)
	deb := system.OSInfo{OS: "linux", Family: "debian", Distro: "debian", Version: "12", MajorVersion: 12}
	debRedisSrc, _ := redisRec.MatchSource(deb, "all")
	if debRedisSrc == nil || debRedisSrc.Packages[0] != "redis-server" {
		t.Fatalf("unexpected Debian 12 redis match: %+v", debRedisSrc)
	}

	// 4. ResolveParams generates random(24) secret & renders template
	pub, sec, merged, err := redisRec.ResolveParams(map[string]string{"maxmemory": "512mb"}, nil)
	if err != nil {
		t.Fatalf("ResolveParams failed: %v", err)
	}
	if pub["maxmemory"] != "512mb" || len(sec["password"]) != 24 {
		t.Fatalf("unexpected resolved params: pub=%v secLen=%d", pub, len(sec["password"]))
	}
	merged["data_dir"] = "/var/lib/redis"
	rendered, err := redisRec.RenderConfig("", merged)
	if err != nil {
		t.Fatalf("RenderConfig failed: %v", err)
	}
	if !strings.Contains(rendered, "maxmemory 512mb") || !strings.Contains(rendered, `requirepass "`+sec["password"]+`"`) {
		t.Fatalf("unexpected rendered redis.conf:\n%s", rendered)
	}
}

func TestExecutorInstallBinaryAndLIFOReverseRollbackOnHealthFailure(t *testing.T) {
	ctx := context.Background()
	tmp := t.TempDir()
	cfg, _ := config.Default()
	cfg.Paths.DataDir = filepath.Join(tmp, "data")
	cfg.Paths.LogDir = filepath.Join(tmp, "log")
	cfg.Paths.RunDir = filepath.Join(tmp, "run")
	_ = os.MkdirAll(cfg.Paths.DataDir, 0o700)

	masterKey, _ := security.LoadOrCreateSecretKey(cfg.SecretKeyPath())
	sealBox, _ := security.NewSealBox(masterKey)
	st, err := store.Open(cfg.DBPath())
	if err != nil {
		t.Fatal(err)
	}
	defer st.Close()

	binPayload := []byte("#!/bin/sh\necho fake-custom-agent\n")
	sum := sha256.Sum256(binPayload)
	binSHA := hex.EncodeToString(sum[:])

	customYAML := `
id: minio
name: MinIO Object Storage
version: "2026.1"
category: storage
params:
  - key: bind
    default: "127.0.0.1"
  - key: port
    default: "9000"
  - key: secret_key
    generate: random(20)
    secret: true
sources:
  - when: {}
    type: binary
    binary_url: "https://dl.mock.local/minio"
    sha256: "` + binSHA + `"
    service: minio
    config_path: /etc/minio/minio.env
    data_dir: /var/lib/minio
config:
  inline: |
    MINIO_VOLUMES="{{.data_dir}}"
    MINIO_ROOT_PASSWORD="{{.secret_key}}"
  mode: "0600"
health:
  tcp: "{{.bind}}:{{.port}}"
  timeout: 2s
uninstall:
  keep_data_by_default: true
`
	recSpec, err := ParseRecipe([]byte(customYAML))
	if err != nil {
		t.Fatalf("ParseRecipe failed: %v", err)
	}

	mockHTTP := &http.Client{
		Transport: rtFunc(func(r *http.Request) (*http.Response, error) {
			return &http.Response{
				StatusCode: http.StatusOK,
				Body:       io.NopCloser(bytes.NewReader(binPayload)),
				Header:     make(http.Header),
			}, nil
		}),
	}
	plat := platform.Detect(slog.New(slog.NewTextHandler(io.Discard, nil)))

	// 1. Health check fails -> reverse rollback MUST clean up downloaded binary & rendered config (§14)
	failExec := NewExecutor(plat, cfg, st, sealBox, nil, InstallHooks{
		HTTPClient: mockHTTP,
		HealthProbeFunc: func(context.Context, string, time.Duration) error {
			return errors.New("port 9000 connection refused")
		},
	})
	var failLog bytes.Buffer
	_, err = failExec.Install(ctx, recSpec, nil, "all", &failLog, nil)
	if err == nil || !strings.Contains(failLog.String(), "[ROLLBACK]") {
		t.Fatalf("expected failure with [ROLLBACK] log, err=%v log=%s", err, failLog.String())
	}
	expectedBin := filepath.Join(cfg.Paths.DataDir, "bin", "minio")
	expectedConf := filepath.Join(cfg.Paths.DataDir, "apps", "minio", "minio.env")
	if _, err := os.Stat(expectedBin); !os.IsNotExist(err) {
		t.Fatalf("expected binary %s cleaned up by reverse rollback", expectedBin)
	}
	if _, err := os.Stat(expectedConf); !os.IsNotExist(err) {
		t.Fatalf("expected rendered config %s cleaned up by reverse rollback", expectedConf)
	}
	if _, err := st.GetApp(ctx, "minio"); !errors.Is(err, store.ErrNotFound) {
		t.Fatalf("expected no app record written on failed install")
	}

	// 2. Health check passes -> installs cleanly, encrypts secret_key, and Uninstall preserves data_dir by default!
	okExec := NewExecutor(plat, cfg, st, sealBox, nil, InstallHooks{
		HTTPClient: mockHTTP,
		HealthProbeFunc: func(context.Context, string, time.Duration) error {
			return nil
		},
	})
	appRec, err := okExec.Install(ctx, recSpec, nil, "all", io.Discard, nil)
	if err != nil {
		t.Fatalf("Executor.Install failed: %v", err)
	}
	secMap, err := okExec.DecryptSecrets(appRec)
	if err != nil || len(secMap["secret_key"]) != 20 {
		t.Fatalf("DecryptSecrets failed: err=%v sec=%v", err, secMap)
	}
	markerFile := filepath.Join(appRec.DataDir, "bucket-obj.dat")
	_ = os.WriteFile(markerFile, []byte("important-user-data"), 0o600)

	if err := okExec.Uninstall(ctx, appRec, false, io.Discard); err != nil {
		t.Fatalf("Executor.Uninstall failed: %v", err)
	}
	if _, err := os.Stat(markerFile); err != nil {
		t.Fatalf("Uninstall with purgeData=false must preserve data_dir (keep_data_by_default): %v", err)
	}
}

func TestMultiVersionDatabaseSelectionDistroOnlyAndImmutableLock(t *testing.T) {
	pgRec, err := GetRecipe("", "postgresql")
	if err != nil {
		t.Fatal(err)
	}
	deb := system.OSInfo{OS: "linux", Family: "debian", Distro: "debian", Version: "12", MajorVersion: 12}

	// 1. Selecting PostgreSQL 17 on Debian matches PGDG source & interpolates versioned packages/paths
	raw17, reason := pgRec.MatchSourceWithParams(deb, "all", map[string]string{"db_version": "17"})
	if raw17 == nil {
		t.Fatalf("expected pg 17 match on Debian, got reason=%q", reason)
	}
	rendered17, err := RenderSourceSpec(raw17, map[string]string{"db_version": "17"})
	if err != nil {
		t.Fatal(err)
	}
	if rendered17.Packages[0] != "postgresql-17" || !strings.Contains(rendered17.ConfigPath, "/17/") {
		t.Fatalf("unexpected rendered pg 17 source: %+v", rendered17)
	}

	// 2. Invalid db_version option must be rejected by ResolveParams whitelist
	if _, _, _, err := pgRec.ResolveParams(map[string]string{"db_version": "99;rm -rf /"}, nil); err == nil {
		t.Fatal("expected invalid db_version option rejected")
	}

	// 3. Under distro_only (L1) policy, external-repo version "17" is blocked while "distro" remains installable
	if blocked, _ := pgRec.MatchSourceWithParams(deb, "distro_only", map[string]string{"db_version": "17"}); blocked != nil {
		t.Fatalf("expected pg 17 (requires L2 pgdg) blocked under distro_only, got %+v", blocked)
	}
	distroSrc, dReason := pgRec.MatchSource(deb, "distro_only")
	if distroSrc == nil || len(distroSrc.Repos) != 0 {
		t.Fatalf("expected pg MatchSource fallback to L1 distro option under distro_only, got src=%+v reason=%q", distroSrc, dReason)
	}

	// 4. Executor.Install records chosen version ("17") and UpdateConfig preserves immutable db_version
	ctx := context.Background()
	tmp := t.TempDir()
	cfg, _ := config.Default()
	cfg.Paths.DataDir = filepath.Join(tmp, "data")
	cfg.Paths.LogDir = filepath.Join(tmp, "log")
	cfg.Paths.RunDir = filepath.Join(tmp, "run")
	_ = os.MkdirAll(cfg.Paths.DataDir, 0o700)

	masterKey, _ := security.LoadOrCreateSecretKey(cfg.SecretKeyPath())
	sealBox, _ := security.NewSealBox(masterKey)
	st, err := store.Open(cfg.DBPath())
	if err != nil {
		t.Fatal(err)
	}
	defer st.Close()

	plat := platform.Detect(slog.New(slog.NewTextHandler(io.Discard, nil)))
	execEngine := NewExecutor(plat, cfg, st, sealBox, nil, InstallHooks{
		HealthProbeFunc: func(context.Context, string, time.Duration) error { return nil },
	})

	rec, err := execEngine.Install(ctx, pgRec, map[string]string{"db_version": "17"}, "all", io.Discard, nil)
	if err != nil {
		t.Fatalf("Install postgresql 17 failed: %v", err)
	}
	if rec.RecipeVersion != "17" || rec.Params["db_version"] != "17" {
		t.Fatalf("expected installed RecipeVersion=17, got %+v", rec)
	}

	// Attempt to mutate immutable db_version -> "14" during UpdateConfig; must remain locked at "17"
	if err := execEngine.UpdateConfig(ctx, pgRec, rec, map[string]string{
		"db_version":     "14",
		"shared_buffers": "256MB",
	}); err != nil {
		t.Fatalf("UpdateConfig failed: %v", err)
	}
	reloaded, err := st.GetApp(ctx, "postgresql")
	if err != nil {
		t.Fatal(err)
	}
	if reloaded.Params["db_version"] != "17" || reloaded.Params["shared_buffers"] != "256MB" {
		t.Fatalf("expected immutable db_version locked at 17 and shared_buffers=256MB, got %v", reloaded.Params)
	}
}
