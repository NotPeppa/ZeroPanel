//go:build linux

package server

import (
	"bytes"
	"context"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/NotPeppa/ZeroPanel/internal/ipc"
	"github.com/NotPeppa/ZeroPanel/internal/security"
	"github.com/NotPeppa/ZeroPanel/internal/store"
)

func TestBackupProfileSaveAndFailure(t *testing.T) {
	dir := t.TempDir()
	st, e := store.Open(filepath.Join(dir, "panel.db"))
	if e != nil {
		t.Fatal(e)
	}
	defer st.Close()
	box, e := security.NewSealBox(make([]byte, 32))
	if e != nil {
		t.Fatal(e)
	}
	s := &CoreServer{opts: Options{Store: st, SealBox: box}}
	t.Setenv("PATH", dir)
	bin := filepath.Join(dir, "rclone")
	if e = os.WriteFile(bin, []byte("#!/bin/sh\ntest \"$RCLONE_CONFIG_ZPBACKUP_SECRET_ACCESS_KEY\" = 'test-good'\n"), 0700); e != nil {
		t.Fatal(e)
	}
	call := func(method, secret string) *httptest.ResponseRecorder {
		r := httptest.NewRequest(method, "/", strings.NewReader(`{"directory":"bucket","user":"id","secret":"`+secret+`"}`))
		r = r.WithContext(ipc.WithClaims(r.Context(), &ipc.IdentityClaims{Username: "test"}))
		r.SetPathValue("target", "s3")
		w := httptest.NewRecorder()
		s.handleBackupProfile(w, r)
		return w
	}
	if w := call("PUT", "test-good"); w.Code != 200 {
		t.Fatal(w.Body.String())
	}
	enc, e := st.GetSetting(context.Background(), profileKey("s3"))
	if e != nil || strings.Contains(enc, "test-good") {
		t.Fatal("not encrypted", e)
	}
	if w := call("PUT", "test-bad"); w.Code == 200 {
		t.Fatal("accepted failing target")
	}
	p, e := s.backupProfile(context.Background(), "s3")
	if e != nil || p.Secret != "test-good" {
		t.Fatal("lost working profile", e)
	}
	if w := call("GET", ""); w.Code != 200 || bytes.Contains(w.Body.Bytes(), []byte("test-good")) {
		t.Fatal("profile readback failed")
	}
}
