//go:build unix

package website

import (
	"io"
	"log/slog"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/NotPeppa/ZeroPanel/internal/config"
	"github.com/NotPeppa/ZeroPanel/internal/store"
	"github.com/NotPeppa/ZeroPanel/internal/system/platform"
	"github.com/NotPeppa/ZeroPanel/internal/system/svc"
)

func TestBuildAppServiceSpecAndSystemdOpenRCRendering(t *testing.T) {
	tmp := t.TempDir()
	cfg, _ := config.Default()
	cfg.Paths.DataDir = filepath.Join(tmp, "data")
	cfg.Paths.LogDir = filepath.Join(tmp, "log")
	cfg.Server.Port = 9800

	plat := platform.Detect(slog.New(slog.NewTextHandler(io.Discard, nil)))

	// 1. Java site: default heap guardrails + JVM options split before -jar + app CLI args after -jar
	javaSite := store.Site{
		ID:         7,
		Name:       "Order Service",
		SiteType:   "java",
		RootDir:    filepath.Join(tmp, "www", "order"),
		SiteUser:   "zp_order",
		AppPort:    8088,
		AppRuntime: "21",
		AppEntry:   "target/order-api.jar",
		AppArgs:    "--spring.profiles.active=prod -Duser.timezone=Asia/Shanghai",
		AppEnv:     "SPRING_DATASOURCE_PASSWORD=s3cr3t\n# comment\nREDIS_HOST=127.0.0.1",
	}

	javaSpec, javaEnv, err := BuildAppServiceSpec(plat, cfg, javaSite)
	if err != nil {
		t.Fatalf("BuildAppServiceSpec(java) failed: %v", err)
	}
	if javaSpec.Name != "zp-app-7" || javaSpec.User != "zp_order" || javaSpec.WorkingDir != javaSite.RootDir {
		t.Fatalf("unexpected Java ServiceSpec metadata: %+v", javaSpec)
	}
	joinedArgs := strings.Join(javaSpec.Args, " ")
	if !strings.Contains(joinedArgs, "-Xms128m -Xmx512m") {
		t.Fatalf("expected default JVM heap flags when -Xmx omitted, got: %s", joinedArgs)
	}
	if !strings.Contains(joinedArgs, "-Duser.timezone=Asia/Shanghai") || !strings.Contains(joinedArgs, "-Dserver.port=8088") {
		t.Fatalf("expected JVM system properties before -jar, got: %s", joinedArgs)
	}
	jarIdx := strings.Index(joinedArgs, "-jar ")
	profIdx := strings.Index(joinedArgs, "--spring.profiles.active=prod")
	if jarIdx < 0 || profIdx < jarIdx {
		t.Fatalf("expected --spring.profiles.active=prod placed after -jar <file>, got: %s", joinedArgs)
	}
	if !strings.Contains(javaEnv, "SERVER_PORT=8088") || !strings.Contains(javaEnv, "SPRING_DATASOURCE_PASSWORD=s3cr3t") {
		t.Fatalf("unexpected Java env output:\n%s", javaEnv)
	}

	// Render systemd & OpenRC and verify isolated User, WorkingDirectory, EnvironmentFile
	sdUnit := svc.RenderSystemdUnit(javaSpec)
	for _, must := range []string{
		"User=zp_order",
		"Group=zp_order",
		"WorkingDirectory=" + javaSite.RootDir,
		"EnvironmentFile=-" + javaSpec.EnvFile,
		"StandardOutput=append:" + javaSpec.LogPath,
	} {
		if !strings.Contains(sdUnit, must) {
			t.Fatalf("RenderSystemdUnit missing %q:\n%s", must, sdUnit)
		}
	}

	rcScript := svc.RenderOpenRCScript(javaSpec)
	for _, must := range []string{
		`command_user="zp_order:zp_order"`,
		`directory="` + javaSite.RootDir + `"`,
		"start_pre()",
	} {
		if !strings.Contains(rcScript, must) {
			t.Fatalf("RenderOpenRCScript missing %q:\n%s", must, rcScript)
		}
	}

	// 2. Python site with .venv present: must prefer .venv/bin/python and preserve 0750 on .venv/bin/*
	pyRoot := filepath.Join(tmp, "www", "pyapp")
	venvBin := filepath.Join(pyRoot, ".venv", "bin")
	if err := os.MkdirAll(venvBin, 0o750); err != nil {
		t.Fatal(err)
	}
	pyBinPath := filepath.Join(venvBin, "python")
	if err := os.WriteFile(pyBinPath, []byte("#!/bin/sh\n"), 0o750); err != nil {
		t.Fatal(err)
	}

	pySite := store.Site{
		ID:         8,
		Name:       "FastAPI App",
		SiteType:   "python",
		RootDir:    pyRoot,
		SiteUser:   "zp_pyapp",
		AppPort:    8001,
		AppRuntime: "uvicorn",
		AppEntry:   "main:app",
		AppArgs:    "--workers 2",
	}
	pySpec, pyEnv, err := BuildAppServiceSpec(plat, cfg, pySite)
	if err != nil {
		t.Fatalf("BuildAppServiceSpec(python) failed: %v", err)
	}
	if pySpec.Binary != pyBinPath {
		t.Fatalf("expected .venv/bin/python (%s), got %s", pyBinPath, pySpec.Binary)
	}
	if got := strings.Join(pySpec.Args, " "); got != "-m uvicorn main:app --host 127.0.0.1 --port 8001 --workers 2" {
		t.Fatalf("unexpected uvicorn args: %s", got)
	}
	if !strings.Contains(pyEnv, "PYTHONUNBUFFERED=1") {
		t.Fatalf("expected PYTHONUNBUFFERED=1 in python env:\n%s", pyEnv)
	}

	// Permission fix must keep .venv/bin/python executable (0750)
	if _, err := InspectOrFixSitePermissions(plat, pySite, "nginx", true); err != nil {
		t.Fatalf("InspectOrFixSitePermissions failed: %v", err)
	}
	stInfo, err := os.Stat(pyBinPath)
	if err != nil || stInfo.Mode().Perm() != 0o750 {
		t.Fatalf("expected .venv/bin/python to retain 0750 executable mode after permission fix, got %04o", stInfo.Mode().Perm())
	}

	// 3. Reject shell metacharacters, LD_PRELOAD, panel port collision, and forbidden users
	badCases := []store.Site{
		{ID: 9, SiteType: "java", RootDir: pyRoot, SiteUser: "root", AppPort: 8090, AppEntry: "app.jar"},
		{ID: 9, SiteType: "java", RootDir: pyRoot, SiteUser: "zp_ok", AppPort: 9800, AppEntry: "app.jar"},
		{ID: 9, SiteType: "java", RootDir: pyRoot, SiteUser: "zp_ok", AppPort: 8090, AppEntry: "app.jar", AppArgs: "-Xmx256m; id"},
		{ID: 9, SiteType: "python", RootDir: pyRoot, SiteUser: "zp_ok", AppPort: 8090, AppRuntime: "uvicorn", AppEntry: "main:app", AppEnv: "LD_PRELOAD=/tmp/evil.so"},
		{ID: 9, SiteType: "java", RootDir: pyRoot, SiteUser: "zp_ok", AppPort: 8090, AppEntry: "../escape.jar"},
	}
	for i, tc := range badCases {
		if _, _, bErr := BuildAppServiceSpec(plat, cfg, tc); bErr == nil {
			t.Fatalf("case #%d expected security validation error, got nil (%+v)", i, tc)
		}
	}

	// 4. Reject command substitution in env and root/uid-0/missing-User raw service units
	if _, err := FormatValidatedEnv("API_KEY=$(id)", nil); err == nil {
		t.Fatal("expected FormatValidatedEnv to block $() command substitution")
	}
	if _, err := FormatValidatedEnv("API_KEY=`whoami`", nil); err == nil {
		t.Fatal("expected FormatValidatedEnv to block backtick command substitution")
	}
	for _, badUnit := range []string{
		"[Service]\nUser=0\nExecStart=/bin/true\n",
		"[Service]\nExecStart=/bin/true\n",
		"command_user=\"0:0\"\n",
	} {
		if err := ValidateRawServiceUnit(badUnit); err == nil {
			t.Fatalf("expected ValidateRawServiceUnit to reject %q", badUnit)
		}
	}
	if err := ValidateRawServiceUnit("[Service]\nUser=zp_app\nExecStart=/bin/true\n"); err != nil {
		t.Fatalf("expected valid non-root unit accepted, got %v", err)
	}
}
