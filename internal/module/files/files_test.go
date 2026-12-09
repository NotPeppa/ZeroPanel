package files

import (
	"archive/tar"
	"archive/zip"
	"bytes"
	"compress/gzip"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"testing"

	"github.com/NotPeppa/ZeroPanel/internal/security"

	"github.com/NotPeppa/ZeroPanel/internal/ipc"
)

func TestCompressAndExtractRoundTrip(t *testing.T) {
	tmp := t.TempDir()
	srcDir := filepath.Join(tmp, "site")
	if err := os.MkdirAll(srcDir, 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(srcDir, "index.html"), []byte("<h1>Hello ZeroPanel</h1>"), 0o644); err != nil {
		t.Fatal(err)
	}

	for _, format := range []string{"tar.gz", "zip"} {
		arcPath := filepath.Join(tmp, "out."+format)
		if err := CompressPaths([]string{srcDir}, arcPath, format); err != nil {
			t.Fatalf("CompressPaths(%s): %v", format, err)
		}
		dest := filepath.Join(tmp, "extracted-"+format)
		if err := ExtractArchive(arcPath, dest); err != nil {
			t.Fatalf("ExtractArchive(%s): %v", format, err)
		}
		got, err := os.ReadFile(filepath.Join(dest, "site", "index.html"))
		if err != nil || string(got) != "<h1>Hello ZeroPanel</h1>" {
			t.Fatalf("round-trip mismatch (%s): err=%v content=%q", format, err, string(got))
		}
	}
}

func TestExtractBlocksZipSlipAndTarSlip(t *testing.T) {
	tmp := t.TempDir()

	// 1. Malicious Zip-Slip archive
	badZip := filepath.Join(tmp, "evil.zip")
	zf, err := os.Create(badZip)
	if err != nil {
		t.Fatal(err)
	}
	zw := zip.NewWriter(zf)
	w, _ := zw.Create("../../escaped.txt")
	_, _ = w.Write([]byte("pwned"))
	_ = zw.Close()
	_ = zf.Close()

	if err := ExtractArchive(badZip, filepath.Join(tmp, "dest-zip")); err == nil {
		t.Fatal("expected Zip-Slip archive to be rejected")
	}

	// 2. Malicious Tar-Slip archive
	badTar := filepath.Join(tmp, "evil.tar.gz")
	tf, err := os.Create(badTar)
	if err != nil {
		t.Fatal(err)
	}
	gz := gzip.NewWriter(tf)
	tw := tar.NewWriter(gz)
	payload := []byte("pwned")
	_ = tw.WriteHeader(&tar.Header{
		Name:     "../../../escaped.txt",
		Mode:     0o644,
		Size:     int64(len(payload)),
		Typeflag: tar.TypeReg,
	})
	_, _ = tw.Write(payload)
	_ = tw.Close()
	_ = gz.Close()
	_ = tf.Close()

	if err := ExtractArchive(badTar, filepath.Join(tmp, "dest-tar")); err == nil {
		t.Fatal("expected Tar-Slip archive to be rejected")
	}
}

func TestSymlinkHardeningEditExtractChmodCompressAndRestrictedAPIKey(t *testing.T) {
	tmp := t.TempDir()
	outsideDir := filepath.Join(tmp, "outside")
	siteDir := filepath.Join(tmp, "site")
	if err := os.MkdirAll(outsideDir, 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.MkdirAll(siteDir, 0o755); err != nil {
		t.Fatal(err)
	}
	outsideFile := filepath.Join(outsideDir, "victim.txt")
	if err := os.WriteFile(outsideFile, []byte("original-root-data"), 0o600); err != nil {
		t.Fatal(err)
	}

	mod := New(nil, siteDir)
	mux := http.NewServeMux()
	mod.Register(mux)

	// H1: Pre-planted predictable `.zp-edit.tmp` symlink MUST NOT overwrite outsideFile
	targetFile := filepath.Join(siteDir, "wp-config.php")
	_ = os.WriteFile(targetFile, []byte("old"), 0o640)
	_ = os.Symlink(outsideFile, targetFile+".zp-edit.tmp")

	rec := httptest.NewRecorder()
	req := httptest.NewRequest(http.MethodPut, "/api/v1/nodes/local/files/content",
		bytes.NewBufferString(`{"path":"/wp-config.php","content":"new-safe-content"}`))
	mux.ServeHTTP(rec, req)
	if rec.Code != http.StatusOK {
		t.Fatalf("expected edit to succeed safely, got %d: %s", rec.Code, rec.Body.String())
	}
	gotOutside, _ := os.ReadFile(outsideFile)
	if string(gotOutside) != "original-root-data" {
		t.Fatalf("H1 symlink escape! outsideFile was overwritten: %q", string(gotOutside))
	}

	// H1b: Direct edit on symlink target itself must be rejected
	linkInSite := filepath.Join(siteDir, "evil-link.php")
	_ = os.Symlink(outsideFile, linkInSite)
	rec2 := httptest.NewRecorder()
	req2 := httptest.NewRequest(http.MethodPut, "/api/v1/nodes/local/files/content",
		bytes.NewBufferString(`{"path":"/evil-link.php","content":"pwn"}`))
	mux.ServeHTTP(rec2, req2)
	if rec2.Code != http.StatusForbidden {
		t.Fatalf("expected 403 when editing symlink target, got %d", rec2.Code)
	}

	// H2: Extracting archive into directory containing pre-existing symlink `sub -> outsideDir` MUST fail
	_ = os.Symlink(outsideDir, filepath.Join(siteDir, "sub"))
	arcZip := filepath.Join(tmp, "payload.zip")
	zf, _ := os.Create(arcZip)
	zw := zip.NewWriter(zf)
	w, _ := zw.Create("sub/pwned.txt")
	_, _ = w.Write([]byte("pwned"))
	_ = zw.Close()
	_ = zf.Close()

	if err := ExtractArchive(arcZip, siteDir); err == nil {
		t.Fatal("H2 regression: ExtractArchive must reject writing through pre-existing directory symlink")
	}
	if _, err := os.Stat(filepath.Join(outsideDir, "pwned.txt")); !os.IsNotExist(err) {
		t.Fatal("H2 regression: file was created outside destDir via pre-existing symlink")
	}

	// H3: Non-recursive chmod on symlink must fail; recursive chmod must not change outsideFile mode
	rec3 := httptest.NewRecorder()
	req3 := httptest.NewRequest(http.MethodPost, "/api/v1/nodes/local/files/chmod",
		bytes.NewBufferString(`{"path":"/evil-link.php","mode":"0777","recursive":false}`))
	mux.ServeHTTP(rec3, req3)
	if rec3.Code == http.StatusOK {
		t.Fatal("H3 regression: non-recursive chmod must refuse symlinks")
	}
	rec4 := httptest.NewRecorder()
	req4 := httptest.NewRequest(http.MethodPost, "/api/v1/nodes/local/files/chmod",
		bytes.NewBufferString(`{"path":"/","mode":"0755","recursive":true}`))
	mux.ServeHTTP(rec4, req4)
	if st, err := os.Stat(outsideFile); err != nil || st.Mode().Perm() != 0o600 {
		t.Fatalf("H3 regression: recursive chmod modified outside symlink target mode to %04o", st.Mode().Perm())
	}

	// M9: Compressing into symlink output destination must be rejected
	outSym := filepath.Join(siteDir, "backup.tar.gz")
	_ = os.Symlink(outsideFile, outSym)
	if err := CompressPaths([]string{targetFile}, outSym, "tar.gz"); err == nil {
		t.Fatal("M9 regression: CompressPaths must refuse writing to a symlink destination")
	}

	// C1 defense-in-depth: Restricted API key cannot download files
	rec5 := httptest.NewRecorder()
	req5 := httptest.NewRequest(http.MethodGet, "/api/v1/nodes/local/files/download?path=/wp-config.php", nil)
	req5 = req5.WithContext(ipc.WithClaims(req5.Context(), &ipc.IdentityClaims{
		SessionID: "apikey:1",
		Scopes:    []string{"mcp:read"},
	}))
	mux.ServeHTTP(rec5, req5)
	if rec5.Code != http.StatusForbidden {
		t.Fatalf("expected 403 for restricted API key file download, got %d", rec5.Code)
	}

	// Trusted symlink root dir (e.g. /www/site -> /data/site): extraction & recursive chmod should work
	// while symlinks inside it or symlinks pointing to /etc remain strictly blocked.
	realDataSite := filepath.Join(tmp, "data-site")
	_ = os.MkdirAll(realDataSite, 0o755)
	_ = os.WriteFile(filepath.Join(realDataSite, "app.txt"), []byte("ok"), 0o600)
	symlinkRoot := filepath.Join(tmp, "www-site-link")
	if err := os.Symlink(realDataSite, symlinkRoot); err != nil {
		t.Fatal(err)
	}
	goodZip := filepath.Join(tmp, "good.zip")
	gzf, _ := os.Create(goodZip)
	gzw := zip.NewWriter(gzf)
	gw, _ := gzw.Create("nested/hello.txt")
	_, _ = gw.Write([]byte("hello"))
	_ = gzw.Close()
	_ = gzf.Close()

	if err := ExtractArchive(goodZip, symlinkRoot); err != nil {
		t.Fatalf("expected extraction into trusted symlink root dir to succeed, got: %v", err)
	}
	if b, err := os.ReadFile(filepath.Join(realDataSite, "nested", "hello.txt")); err != nil || string(b) != "hello" {
		t.Fatalf("expected extracted file inside realDataSite, err=%v got=%q", err, string(b))
	}

	etcLink := filepath.Join(tmp, "bad-etc-link")
	if err := os.Symlink("/etc", etcLink); err == nil {
		if err := ExtractArchive(goodZip, etcLink); err == nil {
			t.Fatal("expected extraction into symlink pointing to /etc to be rejected")
		}
	}
}

func TestRejectIntermediateUntrustedDirectoryLink(t *testing.T) {
	if os.Geteuid() != 0 {
		t.Skip("requires root to assign the symlink to a site user")
	}

	jail := t.TempDir()
	target := filepath.Join(jail, "target")
	link := filepath.Join(jail, "link")
	if err := os.Mkdir(target, 0o750); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(target, link); err != nil {
		t.Fatal(err)
	}
	if err := os.Lchown(link, 65534, 65534); err != nil {
		t.Fatal(err)
	}
	victim := filepath.Join(target, "victim")
	if err := os.Mkdir(victim, 0o750); err != nil {
		t.Fatal(err)
	}
	mux := http.NewServeMux()
	New(nil, jail).Register(mux)
	for _, req := range []*http.Request{
		httptest.NewRequest(http.MethodGet, "/api/v1/nodes/local/files/list?path=/link", nil),
		httptest.NewRequest(http.MethodGet, "/api/v1/nodes/local/files/list?path=/link/victim", nil),
		httptest.NewRequest(http.MethodPost, "/api/v1/nodes/local/files/chmod", bytes.NewBufferString(
			`{"path":"/link/victim","mode":"0777","recursive":true}`)),
	} {
		w := httptest.NewRecorder()
		mux.ServeHTTP(w, req)
		if w.Code != http.StatusBadRequest {
			t.Fatalf("%s returned %d, want 400", req.URL, w.Code)
		}
	}
	if st, err := os.Stat(victim); err != nil || st.Mode().Perm() != 0o750 {
		t.Fatalf("unexpected victim state after chmod: %v, %v", st, err)
	}

	if err := ExtractArchive(filepath.Join(jail, "test.zip"), filepath.Join(link, "new")); err == nil {
		t.Fatal("expected extraction through untrusted parent to fail")
	}
	if _, err := os.Stat(filepath.Join(target, "new")); !os.IsNotExist(err) {
		t.Fatalf("extraction created a directory through the symlink: %v", err)
	}
}

func TestArchiveExtractionKeepsOpenedDirectory(t *testing.T) {
	tmp := t.TempDir()
	dest := filepath.Join(tmp, "destination")
	moved := filepath.Join(tmp, "original")
	outside := filepath.Join(tmp, "other")
	for _, path := range []string{dest, outside} {
		if err := os.Mkdir(path, 0o750); err != nil {
			t.Fatal(err)
		}
	}
	archive := filepath.Join(tmp, "contents.zip")
	file, err := os.Create(archive)
	if err != nil {
		t.Fatal(err)
	}
	zw := zip.NewWriter(file)
	entry, err := zw.Create("nested/test.txt")
	if err != nil {
		t.Fatal(err)
	}
	if _, err := entry.Write([]byte("fixture")); err != nil {
		t.Fatal(err)
	}
	if err := zw.Close(); err != nil {
		t.Fatal(err)
	}
	if err := file.Close(); err != nil {
		t.Fatal(err)
	}
	dir, err := security.OpenTrustedDir(dest)
	if err != nil {
		t.Fatal(err)
	}
	defer dir.Close()
	if err := os.Rename(dest, moved); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(outside, dest); err != nil {
		t.Fatal(err)
	}

	if err := extractArchiveInto(archive, dir); err != nil {
		t.Fatal(err)
	}
	got, err := os.ReadFile(filepath.Join(moved, "nested", "test.txt"))
	if err != nil || string(got) != "fixture" {
		t.Fatalf("original directory: got %q, %v", got, err)
	}
	if _, err := os.Stat(filepath.Join(outside, "nested")); !os.IsNotExist(err) {
		t.Fatalf("replacement directory was accessed: %v", err)
	}
}
