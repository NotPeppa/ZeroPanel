//go:build unix

package website

import (
	"bytes"
	"context"
	"errors"
	"io"
	"log/slog"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/NotPeppa/ZeroPanel/internal/config"
	"github.com/NotPeppa/ZeroPanel/internal/store"
	"github.com/NotPeppa/ZeroPanel/internal/system"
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

type fakePkgManager struct {
	system.PkgManager
	name      string
	installed [][]string
	failPkgs  map[string]error
}

func (f *fakePkgManager) Name() string { return f.name }

func (f *fakePkgManager) Install(_ context.Context, pkgs []string, _ io.Writer) error {
	cp := append([]string(nil), pkgs...)
	f.installed = append(f.installed, cp)
	if len(pkgs) > 0 && f.failPkgs != nil {
		if err, ok := f.failPkgs[pkgs[0]]; ok {
			return err
		}
	}
	return nil
}

type fakePlatform struct {
	system.Platform
	pkg system.PkgManager
}

func (f *fakePlatform) Pkg() system.PkgManager { return f.pkg }

func TestPythonVenvAutoInstallAndPreflightHelpers(t *testing.T) {
	debianErr := `The virtual environment was not created successfully because ensurepip is not
available.  On Debian/Ubuntu systems, you need to install the python3-venv
package using the following command.

    apt install python3.13-venv

You may need to use sudo with that command.`

	if !isMissingEnsurepipError(debianErr) {
		t.Fatal("expected Debian ensurepip error to be detected")
	}
	if !isMissingEnsurepipError("No module named 'venv'") {
		t.Fatal("expected missing venv module error to be detected")
	}
	if isMissingEnsurepipError("permission denied") {
		t.Fatal("unexpected match for unrelated permission error")
	}

	pkgs := inferAptPythonVenvPackages(context.Background(), "", debianErr)
	if len(pkgs) != 2 || pkgs[0] != "python3.13-venv" || pkgs[1] != "python3-venv" {
		t.Fatalf("expected [python3.13-venv python3-venv], got %v", pkgs)
	}

	// Auto-install should try python3.13-venv first, then fall back to python3-venv if unavailable.
	fp := &fakePkgManager{
		name:     "apt",
		failPkgs: map[string]error{"python3.13-venv": errors.New("not found")},
	}
	var logBuf bytes.Buffer
	if !tryAutoInstallPythonVenv(context.Background(), &fakePlatform{pkg: fp}, "", debianErr, &logBuf) {
		t.Fatalf("expected fallback install of python3-venv to succeed, log:\n%s", logBuf.String())
	}
	if len(fp.installed) != 2 || fp.installed[0][0] != "python3.13-venv" || fp.installed[1][0] != "python3-venv" {
		t.Fatalf("unexpected install sequence: %+v", fp.installed)
	}

	// Non-apt package managers should be skipped cleanly.
	dnf := &fakePkgManager{name: "dnf"}
	if tryAutoInstallPythonVenv(context.Background(), &fakePlatform{pkg: dnf}, "", debianErr, &logBuf) {
		t.Fatal("expected non-apt package manager to return false")
	}

	// IsPythonVenvReady must reject half-created .venv missing pip/pyvenv.cfg.
	tmp := t.TempDir()
	siteRoot := filepath.Join(tmp, "pyproj")
	venvBin := filepath.Join(siteRoot, ".venv", "bin")
	if err := os.MkdirAll(venvBin, 0o750); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(venvBin, "python"), []byte("#!/bin/sh\n"), 0o750); err != nil {
		t.Fatal(err)
	}
	if IsPythonVenvReady(siteRoot) {
		t.Fatal("expected incomplete .venv (without pyvenv.cfg and pip) to report not ready")
	}
	if err := os.WriteFile(filepath.Join(siteRoot, ".venv", "pyvenv.cfg"), []byte("home = /usr/bin\n"), 0o640); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(venvBin, "pip"), []byte("#!/bin/sh\n"), 0o750); err != nil {
		t.Fatal(err)
	}
	if !IsPythonVenvReady(siteRoot) {
		t.Fatal("expected complete .venv to report ready")
	}

	// checkDirTraversableForUser must detect a 0700 parent directory blocking another uid/gid.
	// Use a 0755 base directory under /tmp so macOS's 0700 per-user $TMPDIR does not mask the test parent.
	traverseBase, err := os.MkdirTemp("/tmp", "zp-traverse-test-*")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = os.RemoveAll(traverseBase) })
	if err := os.Chmod(traverseBase, 0o755); err != nil {
		t.Fatal(err)
	}
	lockedParent := filepath.Join(traverseBase, "root-like")
	childDir := filepath.Join(lockedParent, "apps", "demo")
	if err := os.MkdirAll(childDir, 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.Chmod(lockedParent, 0o700); err != nil {
		t.Fatal(err)
	}
	defer os.Chmod(lockedParent, 0o755)

	otherUID := uint32(os.Getuid()) + 12345
	otherGID := uint32(os.Getgid()) + 12345
	if err := checkDirTraversableForUser("zp_demo", otherUID, otherGID, childDir); err == nil {
		t.Fatal("expected checkDirTraversableForUser to reject 0700 parent directory")
	} else if !strings.Contains(err.Error(), lockedParent) {
		t.Fatalf("expected error to name blocking parent %s, got: %v", lockedParent, err)
	}
	if err := os.Chmod(lockedParent, 0o711); err != nil {
		t.Fatal(err)
	}
	if err := checkDirTraversableForUser("zp_demo", otherUID, otherGID, childDir); err != nil {
		t.Fatalf("expected 0711 parent directory to be traversable, got: %v", err)
	}
}

func TestPythonSrcLayoutPYTHONPATHAndPipPackageValidation(t *testing.T) {
	tmp := t.TempDir()
	cfg, _ := config.Default()
	cfg.Paths.DataDir = filepath.Join(tmp, "data")
	cfg.Paths.LogDir = filepath.Join(tmp, "log")
	plat := platform.Detect(slog.New(slog.NewTextHandler(io.Discard, nil)))

	// 1. src-layout project should automatically receive PYTHONPATH=<root>/src unless user overrides it.
	srcRoot := filepath.Join(tmp, "photon-wxpush")
	srcDir := filepath.Join(srcRoot, "src")
	if err := os.MkdirAll(srcDir, 0o750); err != nil {
		t.Fatal(err)
	}
	pySite := store.Site{
		ID:         12,
		Name:       "wxpush",
		SiteType:   "python",
		RootDir:    srcRoot,
		SiteUser:   "zp_wxpush",
		AppPort:    8012,
		AppRuntime: "uvicorn",
		AppEntry:   "wxpush:app",
	}
	_, envContent, err := BuildAppServiceSpec(plat, cfg, pySite)
	if err != nil {
		t.Fatalf("BuildAppServiceSpec failed: %v", err)
	}
	if !strings.Contains(envContent, "PYTHONPATH="+srcDir) {
		t.Fatalf("expected auto PYTHONPATH=%s in env, got:\n%s", srcDir, envContent)
	}

	// Custom PYTHONPATH must take precedence over auto-detected src/.
	pySite.AppEnv = "PYTHONPATH=/custom/lib"
	_, customEnv, err := BuildAppServiceSpec(plat, cfg, pySite)
	if err != nil {
		t.Fatalf("BuildAppServiceSpec(custom PYTHONPATH) failed: %v", err)
	}
	if !strings.Contains(customEnv, "PYTHONPATH=/custom/lib") || strings.Contains(customEnv, "PYTHONPATH="+srcDir) {
		t.Fatalf("expected custom PYTHONPATH to override default, got:\n%s", customEnv)
	}

	// 2. hasLocalPythonProjectManifest detects pyproject.toml and setup.py.
	if hasLocalPythonProjectManifest(srcRoot) {
		t.Fatal("expected false before pyproject.toml/setup.py exists")
	}
	if err := os.WriteFile(filepath.Join(srcRoot, "pyproject.toml"), []byte("[project]\nname='wxpush'\n"), 0o640); err != nil {
		t.Fatal(err)
	}
	if !hasLocalPythonProjectManifest(srcRoot) {
		t.Fatal("expected true when pyproject.toml exists")
	}

	// 3. ParseSafePipPackages accepts valid specs and rejects flags/URLs/shell metacharacters.
	pkgs, err := ParseSafePipPackages("wxpush, requests>=2.31,<3\nuvicorn[standard]==0.30.0 wxpush")
	if err != nil {
		t.Fatalf("ParseSafePipPackages valid failed: %v", err)
	}
	if len(pkgs) != 3 || pkgs[0] != "wxpush" || pkgs[1] != "requests>=2.31,<3" || pkgs[2] != "uvicorn[standard]==0.30.0" {
		t.Fatalf("unexpected parsed packages: %v", pkgs)
	}
	for _, bad := range []string{
		"",
		"-r /etc/passwd",
		"--index-url=http://evil",
		"git+https://github.com/a/b.git",
		"wxpush; id",
		"../localpkg",
	} {
		if _, err := ParseSafePipPackages(bad); err == nil {
			t.Fatalf("expected ParseSafePipPackages to reject %q", bad)
		}
	}
}
