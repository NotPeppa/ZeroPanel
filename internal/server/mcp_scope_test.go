package server

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/pem"
	"math/big"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"testing"
	"time"

	"github.com/NotPeppa/ZeroPanel/internal/config"
)

func TestCheckAPIKeyScopeForRequest(t *testing.T) {
	// 1. mcp:read key
	readScopes := `["mcp:read"]`
	if err := checkAPIKeyScopeForRequest(readScopes, http.MethodPost, "/api/v1/mcp"); err != nil {
		t.Fatalf("mcp:read should allow POST /api/v1/mcp, got: %v", err)
	}
	if err := checkAPIKeyScopeForRequest(readScopes, http.MethodGet, "/api/v1/nodes/local/overview"); err != nil {
		t.Fatalf("mcp:read should allow GET overview, got: %v", err)
	}
	if err := checkAPIKeyScopeForRequest(readScopes, http.MethodPost, "/api/v1/nodes/local/services/action"); err == nil {
		t.Fatalf("mcp:read must block REST POST service action")
	}
	if err := checkAPIKeyScopeForRequest(readScopes, http.MethodGet, "/api/v1/nodes/local/databases/1/reveal"); err == nil {
		t.Fatalf("mcp:read must block database password reveal endpoint")
	}
	if err := checkAPIKeyScopeForRequest(readScopes, http.MethodGet, "/api/v1/api-keys"); err == nil {
		t.Fatalf("mcp:read must block listing API keys")
	}
	// C1 regression: mcp:read MUST NOT access interactive WS terminal, docker exec, or direct REST file reads/downloads
	for _, blockedRead := range []string{
		"/api/v1/nodes/local/ws/terminal",
		"/api/v1/nodes/node-1/ws/terminal",
		"/api/v1/nodes/local/ws/docker/exec",
		"/api/v1/nodes/local/files/content",
		"/api/v1/nodes/local/files/download",
		"/api/v1/nodes/local/files/list",
		"/api/v1/security/oidc/config",
		"/api/v1/notify/channels",
	} {
		if err := checkAPIKeyScopeForRequest(readScopes, http.MethodGet, blockedRead); err == nil {
			t.Fatalf("mcp:read must block %s", blockedRead)
		}
	}
	if err := checkAPIKeyScopeForRequestWithOpts(readScopes, http.MethodGet, "/api/v1/nodes/local/overview", true, false); err == nil {
		t.Fatalf("mcp:read must block WebSocket upgrades regardless of path")
	}
	if err := checkAPIKeyScopeForRequestWithOpts(readScopes, http.MethodGet, "/api/v1/nodes/node-1/files/content", false, true); err != nil {
		t.Fatalf("vetted internal MCP relay should allow /files/content for mcp:read, got: %v", err)
	}
	if err := checkAPIKeyScopeForRequestWithOpts(readScopes, http.MethodGet, "/api/v1/nodes/node-1/files/download", false, true); err == nil {
		t.Fatalf("even internal MCP relay must block /files/download for mcp:read")
	}

	// 2. mcp:ops key
	opsScopes := `["mcp:ops"]`
	if err := checkAPIKeyScopeForRequest(opsScopes, http.MethodPost, "/api/v1/nodes/local/services/action"); err != nil {
		t.Fatalf("mcp:ops should allow service action, got: %v", err)
	}
	for _, blockedWS := range []string{
		"/api/v1/nodes/local/ws/terminal",
		"/api/v1/nodes/local/terminal/prepare",
		"/api/v1/nodes/local/ws/docker/exec",
	} {
		if err := checkAPIKeyScopeForRequest(opsScopes, http.MethodGet, blockedWS); err == nil {
			t.Fatalf("mcp:ops must block interactive shell/WS route %s", blockedWS)
		}
	}
	for _, takeoverPath := range []string{
		"/api/v1/lifecycle/uninstall",
		"/api/v1/lifecycle/restore",
		"/api/v1/lifecycle/backups/restore",
		"/api/v1/lifecycle/backups/upload",
		"/api/v1/lifecycle/update/apply",
		"/api/v1/lifecycle/rollback",
		"/api/v1/auth/password",
		"/api/v1/auth/username",
		"/api/v1/security/2fa/disable",
		"/api/v1/security/oidc/config",
		"/api/v1/sessions/revoke-others",
		"/api/v1/api-keys",
		"/api/v1/settings/panel",
		"/api/v1/nodes/join-tokens",
		"/api/v1/nodes/role",
		"/api/v1/nodes/batch-upgrade",
		"/api/v1/notify/channels",
	} {
		if err := checkAPIKeyScopeForRequest(opsScopes, http.MethodPost, takeoverPath); err == nil {
			t.Fatalf("mcp:ops must block panel takeover route %s", takeoverPath)
		}
	}
	if err := checkAPIKeyScopeForRequest(opsScopes, http.MethodDelete, "/api/v1/nodes/node-abc"); err == nil {
		t.Fatalf("mcp:ops must block revoking cluster nodes")
	}

	// 3. Full admin "*" key
	fullScopes := `["*"]`
	if err := checkAPIKeyScopeForRequest(fullScopes, http.MethodPost, "/api/v1/settings/panel"); err != nil {
		t.Fatalf("* key should allow panel settings, got: %v", err)
	}
	if err := checkAPIKeyScopeForRequestWithOpts(fullScopes, http.MethodGet, "/api/v1/nodes/local/ws/terminal", true, false); err != nil {
		t.Fatalf("* key should allow WS terminal, got: %v", err)
	}
}

func TestValidatePanelLogoValue(t *testing.T) {
	validCases := []string{
		"",
		"https://cdn.example.com/brand/logo.png",
		"data:image/png;base64,iVBORw0KGgo=",
		"data:image/svg+xml;base64,PHN2Zy8+",
	}
	for _, tc := range validCases {
		if _, err := validatePanelLogoValue(tc); err != nil {
			t.Fatalf("expected %q to be valid logo, got err: %v", tc, err)
		}
	}

	invalidCases := []string{
		"javascript:alert(1)",
		"data:text/html;base64,PHNjcmlwdD5hbGVydCgxKTwvc2NyaXB0Pg==",
		"data:image/png;base64,!!!not-base64!!!",
		"https://evil.example.com/\"><script>",
		"/etc/passwd",
	}
	for _, tc := range invalidCases {
		if _, err := validatePanelLogoValue(tc); err == nil {
			t.Fatalf("expected %q to be rejected as unsafe panel logo", tc)
		}
	}
}

func TestResolveLocalGatewayDialAddr(t *testing.T) {
	cases := []struct {
		listen string
		port   int
		want   string
	}{
		{"", 9800, "127.0.0.1:9800"},
		{"0.0.0.0", 9800, "127.0.0.1:9800"},
		{"::", 9800, "[::1]:9800"},
		{"[::]", 9800, "[::1]:9800"},
		{"127.0.0.1", 8443, "127.0.0.1:8443"},
		{"10.0.0.5", 9800, "10.0.0.5:9800"},
		{"fd00::1", 9800, "[fd00::1]:9800"},
	}
	for _, tc := range cases {
		cfg := config.Config{Server: config.ServerConfig{Listen: tc.listen, Port: tc.port}}
		if got := resolveLocalGatewayDialAddr(cfg); got != tc.want {
			t.Fatalf("resolveLocalGatewayDialAddr(%q, %d) = %q, want %q", tc.listen, tc.port, got, tc.want)
		}
	}
}

func generateDomainOnlyCert(t *testing.T, dnsName string) (certPEM, keyPEM []byte, tlsCert tls.Certificate) {
	t.Helper()
	priv, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	tmpl := &x509.Certificate{
		SerialNumber: big.NewInt(1),
		Subject:      pkix.Name{CommonName: dnsName},
		DNSNames:     []string{dnsName}, // Deliberately NO 127.0.0.1 IP SAN!
		NotBefore:    time.Now().Add(-time.Hour),
		NotAfter:     time.Now().Add(24 * time.Hour),
		KeyUsage:     x509.KeyUsageDigitalSignature,
		ExtKeyUsage:  []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, &priv.PublicKey, priv)
	if err != nil {
		t.Fatal(err)
	}
	certPEM = pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der})
	keyDER, err := x509.MarshalECPrivateKey(priv)
	if err != nil {
		t.Fatal(err)
	}
	keyPEM = pem.EncodeToMemory(&pem.Block{Type: "EC PRIVATE KEY", Bytes: keyDER})
	tlsCert, err = tls.X509KeyPair(certPEM, keyPEM)
	if err != nil {
		t.Fatal(err)
	}
	return certPEM, keyPEM, tlsCert
}

func TestBuildLocalGatewayTLSConfigPinsDomainCertOnLoopback(t *testing.T) {
	tmp := t.TempDir()
	cfg := config.Config{
		Server: config.ServerConfig{
			TLSMode: "acme",
			Domain:  "panel.example.com",
		},
		Paths: config.PathsConfig{DataDir: tmp},
	}
	if err := os.MkdirAll(filepath.Dir(cfg.TLSCertPath()), 0o750); err != nil {
		t.Fatal(err)
	}
	certPEM, keyPEM, tlsCert := generateDomainOnlyCert(t, "panel.example.com")
	if err := os.WriteFile(cfg.TLSCertPath(), certPEM, 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(cfg.TLSKeyPath(), keyPEM, 0o600); err != nil {
		t.Fatal(err)
	}

	// 1. Connecting to local gateway by 127.0.0.1 using a domain-only ACME/custom cert succeeds via leaf pinning
	goodSrv := httptest.NewUnstartedServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusOK)
	}))
	goodSrv.TLS = &tls.Config{Certificates: []tls.Certificate{tlsCert}}
	goodSrv.StartTLS()
	defer goodSrv.Close()

	cli := &http.Client{Transport: &http.Transport{TLSClientConfig: buildLocalGatewayTLSConfig(cfg)}}
	resp, err := cli.Get(goodSrv.URL)
	if err != nil {
		t.Fatalf("expected pinned domain-only cert on 127.0.0.1 to succeed, got: %v", err)
	}
	_ = resp.Body.Close()

	// 2. Connecting to a different TLS certificate is rejected by leaf pinning
	_, _, rogueCert := generateDomainOnlyCert(t, "panel.example.com")
	rogueSrv := httptest.NewUnstartedServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusOK)
	}))
	rogueSrv.TLS = &tls.Config{Certificates: []tls.Certificate{rogueCert}}
	rogueSrv.StartTLS()
	defer rogueSrv.Close()

	if _, err := cli.Get(rogueSrv.URL); err == nil {
		t.Fatalf("expected mismatched TLS certificate to be rejected by leaf pin")
	}
}
