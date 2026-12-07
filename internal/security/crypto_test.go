package security

import (
	"path/filepath"
	"testing"
)

func TestArgon2idPasswordHashAndVerify(t *testing.T) {
	hash, err := HashPassword("CorrectHorse!99")
	if err != nil {
		t.Fatalf("HashPassword: %v", err)
	}
	ok, err := VerifyPassword("CorrectHorse!99", hash)
	if err != nil || !ok {
		t.Fatalf("expected valid password verification, err=%v", err)
	}
	ok, err = VerifyPassword("WrongPassword!99", hash)
	if err != nil || ok {
		t.Fatalf("expected wrong password to fail")
	}
}

func TestSealBoxPurposeIsolation(t *testing.T) {
	dir := t.TempDir()
	key, err := LoadOrCreateSecretKey(filepath.Join(dir, "secret.key"))
	if err != nil {
		t.Fatalf("LoadOrCreateSecretKey: %v", err)
	}
	box, err := NewSealBox(key)
	if err != nil {
		t.Fatalf("NewSealBox: %v", err)
	}
	ct, err := box.Encrypt("totp", []byte("JBSWY3DPEHPK3PXP"))
	if err != nil {
		t.Fatalf("Encrypt: %v", err)
	}
	pt, err := box.Decrypt("totp", ct)
	if err != nil || string(pt) != "JBSWY3DPEHPK3PXP" {
		t.Fatalf("Decrypt failed: %v %q", err, string(pt))
	}
	if _, err := box.Decrypt("db_password", ct); err == nil {
		t.Fatal("expected cross-purpose decryption to fail")
	}
}
