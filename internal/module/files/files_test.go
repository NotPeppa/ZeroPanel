package files

import (
	"archive/tar"
	"archive/zip"
	"compress/gzip"
	"os"
	"path/filepath"
	"testing"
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
