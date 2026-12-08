package store

import (
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/pem"
	"math/big"
	"os"
	"path/filepath"
	"testing"
	"time"
)

func TestStoreMigrationsUserAndVacuumBackup(t *testing.T) {
	ctx := context.Background()
	dir := t.TempDir()
	dbPath := filepath.Join(dir, "panel.db")

	st, err := Open(dbPath)
	if err != nil {
		t.Fatalf("Open: %v", err)
	}
	defer st.Close()

	if err := st.IntegrityCheck(ctx); err != nil {
		t.Fatalf("IntegrityCheck: %v", err)
	}

	u, err := st.CreateUser(ctx, "admin", "$argon2id$v=19$m=65536,t=3,p=2$salt$hash")
	if err != nil {
		t.Fatalf("CreateUser: %v", err)
	}
	if u.Username != "admin" {
		t.Fatalf("unexpected user: %+v", u)
	}

	if err := st.WriteAudit(ctx, "admin", "127.0.0.1", "test.action", "panel", "success", ""); err != nil {
		t.Fatalf("WriteAudit: %v", err)
	}
	logs, err := st.ListRecentAudit(ctx, 10)
	if err != nil || len(logs) != 1 {
		t.Fatalf("expected 1 audit log, got %d (err=%v)", len(logs), err)
	}

	snapPath := filepath.Join(dir, "snap.db")
	if err := st.VacuumInto(snapPath); err != nil {
		t.Fatalf("VacuumInto: %v", err)
	}
	snapStore, err := Open(snapPath)
	if err != nil {
		t.Fatalf("Open snapshot: %v", err)
	}
	defer snapStore.Close()
	admin2, err := snapStore.GetPrimaryAdmin(ctx)
	if err != nil || admin2.Username != "admin" {
		t.Fatalf("snapshot missing admin user: %v", err)
	}

	// Verify join-token note extraction & non-destructive node display alias updates (preserving raw OS hostname)
	now := time.Now().UTC()
	if err := st.CreateJoinToken(ctx, "tok-hash-1", "香港边缘-01", "admin", now.Add(15*time.Minute)); err != nil {
		t.Fatal(err)
	}
	note, err := st.ConsumeJoinTokenReturningNote(ctx, "tok-hash-1", "node-hk01", now)
	if err != nil || note != "香港边缘-01" {
		t.Fatalf("expected join token note '香港边缘-01', got %q (err=%v)", note, err)
	}
	if err := st.UpsertNode(ctx, &NodeRecord{
		ID:       "node-hk01",
		Name:     note,
		Hostname: "ecs-hk-raw-host",
		OS:       "debian",
		Arch:     "amd64",
	}); err != nil {
		t.Fatal(err)
	}
	if err := st.UpdateNodeName(ctx, "node-hk01", "香港生产网关-A"); err != nil {
		t.Fatal(err)
	}
	gotNode, err := st.GetNode(ctx, "node-hk01")
	if err != nil || gotNode.Name != "香港生产网关-A" || gotNode.Hostname != "ecs-hk-raw-host" {
		t.Fatalf("expected alias updated while preserving raw OS hostname, got %+v (err=%v)", gotNode, err)
	}
}

func TestSyncCertificateFromDiskOnListAndGet(t *testing.T) {
	ctx := context.Background()
	dir := t.TempDir()
	st, err := Open(filepath.Join(dir, "panel.db"))
	if err != nil {
		t.Fatalf("Open: %v", err)
	}
	defer st.Close()

	certPath := filepath.Join(dir, "fullchain.pem")
	keyPath := filepath.Join(dir, "privkey.pem")

	baseNow := time.Now().UTC().Truncate(time.Second)
	oldNB := baseNow.Add(-60 * 24 * time.Hour)
	oldNA := baseNow.Add(5 * 24 * time.Hour)

	initialPEM := buildTestCertChainPEM(t, []string{"example.com"}, "Let's Encrypt R10", oldNB, oldNA, false)
	if err := os.WriteFile(certPath, initialPEM, 0o644); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(keyPath, []byte("dummy"), 0o600); err != nil {
		t.Fatal(err)
	}

	created, err := st.CreateCertificate(ctx, &Certificate{
		Name:          "example.com (本机导入)",
		Domains:       []string{"example.com"},
		Source:        "custom",
		ChallengeType: "none",
		CertPath:      certPath,
		KeyPath:       keyPath,
		Issuer:        "Let's Encrypt R10",
		NotBefore:     oldNB,
		NotAfter:      oldNA,
	})
	if err != nil {
		t.Fatalf("CreateCertificate: %v", err)
	}

	// Unchanged disk file must not trigger an update.
	updated, err := st.SyncCertificateFromDisk(ctx, created)
	if err != nil || updated {
		t.Fatalf("expected unchanged disk cert not to update, got updated=%v err=%v", updated, err)
	}

	// Simulate external renewal (e.g. certbot/acme.sh) replacing fullchain.pem with CA + leaf chain and expanded SAN.
	newNB := baseNow.Add(-1 * time.Hour)
	newNA := baseNow.Add(89 * 24 * time.Hour)
	renewedPEM := buildTestCertChainPEM(t, []string{"example.com", "www.example.com"}, "Let's Encrypt R11", newNB, newNA, true)
	if err := os.WriteFile(certPath, renewedPEM, 0o644); err != nil {
		t.Fatal(err)
	}

	list, err := st.ListCertificates(ctx)
	if err != nil || len(list) != 1 {
		t.Fatalf("ListCertificates: len=%d err=%v", len(list), err)
	}
	if !list[0].NotAfter.Equal(newNA) || !list[0].NotBefore.Equal(newNB) {
		t.Fatalf("expected refreshed validity [%s, %s], got [%s, %s]", newNB, newNA, list[0].NotBefore, list[0].NotAfter)
	}
	if list[0].Issuer != "Let's Encrypt R11" {
		t.Fatalf("expected refreshed issuer Let's Encrypt R11, got %q", list[0].Issuer)
	}
	if len(list[0].Domains) != 2 || list[0].Domains[1] != "www.example.com" {
		t.Fatalf("expected refreshed SAN domains, got %v", list[0].Domains)
	}

	// Remove the disk file to confirm the refreshed validity was persisted to SQLite, not just computed transiently.
	_ = os.Remove(certPath)
	persisted, err := st.GetCertificate(ctx, created.ID)
	if err != nil {
		t.Fatalf("GetCertificate: %v", err)
	}
	if !persisted.NotAfter.Equal(newNA) || persisted.Issuer != "Let's Encrypt R11" {
		t.Fatalf("expected SQLite row persisted refreshed validity, got NotAfter=%s Issuer=%q", persisted.NotAfter, persisted.Issuer)
	}
}

func buildTestCertChainPEM(t *testing.T, domains []string, issuerCN string, notBefore, notAfter time.Time, includeIntermediateCA bool) []byte {
	t.Helper()
	caKey, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	caTmpl := &x509.Certificate{
		SerialNumber:          big.NewInt(100),
		Subject:               pkix.Name{CommonName: issuerCN, Organization: []string{"Test CA"}},
		NotBefore:             notBefore.Add(-365 * 24 * time.Hour),
		NotAfter:              notAfter.Add(5 * 365 * 24 * time.Hour),
		KeyUsage:              x509.KeyUsageCertSign | x509.KeyUsageCRLSign,
		BasicConstraintsValid: true,
		IsCA:                  true,
	}
	caDER, err := x509.CreateCertificate(rand.Reader, caTmpl, caTmpl, &caKey.PublicKey, caKey)
	if err != nil {
		t.Fatal(err)
	}
	caCert, err := x509.ParseCertificate(caDER)
	if err != nil {
		t.Fatal(err)
	}

	leafKey, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	leafTmpl := &x509.Certificate{
		SerialNumber:          big.NewInt(200),
		Subject:               pkix.Name{CommonName: domains[0]},
		DNSNames:              domains,
		NotBefore:             notBefore,
		NotAfter:              notAfter,
		KeyUsage:              x509.KeyUsageDigitalSignature | x509.KeyUsageKeyEncipherment,
		ExtKeyUsage:           []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
		BasicConstraintsValid: true,
		IsCA:                  false,
	}
	leafDER, err := x509.CreateCertificate(rand.Reader, leafTmpl, caCert, &leafKey.PublicKey, caKey)
	if err != nil {
		t.Fatal(err)
	}

	out := pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: leafDER})
	if includeIntermediateCA {
		out = append(out, pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: caDER})...)
	}
	return out
}
