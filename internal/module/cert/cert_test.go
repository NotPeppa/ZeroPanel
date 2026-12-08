package cert

import (
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/json"
	"encoding/pem"
	"math/big"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"testing"
	"time"

	"github.com/NotPeppa/ZeroPanel/internal/config"
	"github.com/NotPeppa/ZeroPanel/internal/store"
)

func TestHandleListCertsRefreshesValidityFromDisk(t *testing.T) {
	ctx := context.Background()
	tmp := t.TempDir()
	st, err := store.Open(filepath.Join(tmp, "panel.db"))
	if err != nil {
		t.Fatalf("store.Open: %v", err)
	}
	defer st.Close()

	cfg, err := config.Default()
	if err != nil {
		t.Fatalf("config.Default: %v", err)
	}
	cfg.Paths.DataDir = tmp
	mod := New(cfg, st, nil, nil, nil)
	mux := http.NewServeMux()
	mod.Register(mux)

	certPath := filepath.Join(tmp, "ext-fullchain.pem")
	keyPath := filepath.Join(tmp, "ext-privkey.pem")

	now := time.Now().UTC().Truncate(time.Second)
	initialNA := now.Add(3 * 24 * time.Hour + 2 * time.Hour)
	pem1, key1 := makeLeafPEM(t, []string{"app.example.com"}, "R10", now.Add(-60*24*time.Hour), initialNA)
	if err := os.WriteFile(certPath, pem1, 0o644); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(keyPath, key1, 0o600); err != nil {
		t.Fatal(err)
	}

	_, err = st.CreateCertificate(ctx, &store.Certificate{
		Name:          "app.example.com",
		Domains:       []string{"app.example.com"},
		Source:        "custom",
		ChallengeType: "none",
		CertPath:      certPath,
		KeyPath:       keyPath,
		Issuer:        "R10",
		NotBefore:     now.Add(-60 * 24 * time.Hour),
		NotAfter:      initialNA,
	})
	if err != nil {
		t.Fatalf("CreateCertificate: %v", err)
	}

	type listResp struct {
		Items []struct {
			ID       int64     `json:"id"`
			Issuer   string    `json:"issuer"`
			Domains  []string  `json:"domains"`
			NotAfter time.Time `json:"not_after"`
			DaysLeft int       `json:"days_left"`
		} `json:"items"`
	}

	fetchList := func() listResp {
		t.Helper()
		req := httptest.NewRequest(http.MethodGet, "/api/v1/nodes/local/certs", nil)
		rec := httptest.NewRecorder()
		mux.ServeHTTP(rec, req)
		if rec.Code != http.StatusOK {
			t.Fatalf("expected 200, got %d: %s", rec.Code, rec.Body.String())
		}
		var out listResp
		if err := json.Unmarshal(rec.Body.Bytes(), &out); err != nil {
			t.Fatalf("decode response: %v", err)
		}
		return out
	}

	before := fetchList()
	if len(before.Items) != 1 || before.Items[0].DaysLeft != 3 {
		t.Fatalf("expected initial days_left=3, got %+v", before.Items)
	}

	// Replace certificate file on disk (simulating external renewal) and refresh list endpoint.
	renewedNA := now.Add(89 * 24 * time.Hour + 12 * time.Hour)
	pem2, _ := makeLeafPEM(t, []string{"app.example.com", "api.example.com"}, "R11", now.Add(-1*time.Hour), renewedNA)
	if err := os.WriteFile(certPath, pem2, 0o644); err != nil {
		t.Fatal(err)
	}

	after := fetchList()
	if len(after.Items) != 1 {
		t.Fatalf("expected 1 cert, got %d", len(after.Items))
	}
	if after.Items[0].DaysLeft != 89 {
		t.Fatalf("expected refreshed days_left=89, got %d (not_after=%s)", after.Items[0].DaysLeft, after.Items[0].NotAfter)
	}
	if !after.Items[0].NotAfter.Equal(renewedNA) {
		t.Fatalf("expected not_after=%s, got %s", renewedNA, after.Items[0].NotAfter)
	}
	if after.Items[0].Issuer != "R11" {
		t.Fatalf("expected issuer R11, got %q", after.Items[0].Issuer)
	}
}

func makeLeafPEM(t *testing.T, domains []string, issuerCN string, nb, na time.Time) (certPEM, keyPEM []byte) {
	t.Helper()
	caKey, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	caTmpl := &x509.Certificate{
		SerialNumber:          big.NewInt(1),
		Subject:               pkix.Name{CommonName: issuerCN},
		NotBefore:             nb.Add(-24 * time.Hour),
		NotAfter:              na.Add(365 * 24 * time.Hour),
		KeyUsage:              x509.KeyUsageCertSign,
		BasicConstraintsValid: true,
		IsCA:                  true,
	}
	caDER, err := x509.CreateCertificate(rand.Reader, caTmpl, caTmpl, &caKey.PublicKey, caKey)
	if err != nil {
		t.Fatal(err)
	}
	caCert, _ := x509.ParseCertificate(caDER)

	leafKey, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	leafTmpl := &x509.Certificate{
		SerialNumber:          big.NewInt(2),
		Subject:               pkix.Name{CommonName: domains[0]},
		DNSNames:              domains,
		NotBefore:             nb,
		NotAfter:              na,
		KeyUsage:              x509.KeyUsageDigitalSignature,
		ExtKeyUsage:           []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
		BasicConstraintsValid: true,
	}
	leafDER, err := x509.CreateCertificate(rand.Reader, leafTmpl, caCert, &leafKey.PublicKey, caKey)
	if err != nil {
		t.Fatal(err)
	}
	keyDER, err := x509.MarshalECPrivateKey(leafKey)
	if err != nil {
		t.Fatal(err)
	}
	return pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: leafDER}),
		pem.EncodeToMemory(&pem.Block{Type: "EC PRIVATE KEY", Bytes: keyDER})
}
