package lifecycle

import (
	"context"
	"crypto/sha256"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestRemoteBackupImport(t *testing.T) {
	dir := t.TempDir()
	const name = "snapshot.tar.gz.enc"
	const payload = "sample"
	sum := fmt.Sprintf("%x", sha256.Sum256([]byte(payload)))
	if _, _, ok := splitRemoteKey(sum + "--" + name); !ok {
		t.Fatal("valid key rejected")
	}
	for _, s := range []string{sum + "--../" + name, sum + "---flag.tar.gz", "sha--" + name, sum + "--a:b.tar.gz"} {
		if _, _, ok := splitRemoteKey(s); ok {
			t.Fatal("unsafe key", s)
		}
	}
	if err := importRemoteStream(dir, name, sum, strings.NewReader("bad")); err == nil {
		t.Fatal("corruption accepted")
	}
	entries, err := os.ReadDir(dir)
	if err != nil || len(entries) != 0 {
		t.Fatal("partial file left", entries, err)
	}
	if err := importRemoteStream(dir, name, sum, strings.NewReader(payload)); err != nil {
		t.Fatal(err)
	}
	other := "other"
	if err := importRemoteStream(dir, name, fmt.Sprintf("%x", sha256.Sum256([]byte(other))), strings.NewReader(other)); err == nil {
		t.Fatal("overwrote existing archive")
	}
	got, err := os.ReadFile(filepath.Join(dir, name))
	if err != nil || string(got) != payload {
		t.Fatal("existing archive changed", err)
	}
	if _, err := remoteCmd(context.Background(), ":local:", "cat", "", nil); err == nil {
		t.Fatal("accepted arbitrary destination")
	}
}
