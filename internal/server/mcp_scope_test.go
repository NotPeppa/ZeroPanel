package server

import (
	"net/http"
	"testing"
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

	// 2. mcp:ops key
	opsScopes := `["mcp:ops"]`
	if err := checkAPIKeyScopeForRequest(opsScopes, http.MethodPost, "/api/v1/nodes/local/services/action"); err != nil {
		t.Fatalf("mcp:ops should allow service action, got: %v", err)
	}
	for _, takeoverPath := range []string{
		"/api/v1/lifecycle/uninstall",
		"/api/v1/lifecycle/restore",
		"/api/v1/auth/password",
		"/api/v1/auth/username",
		"/api/v1/security/2fa/disable",
		"/api/v1/security/oidc/config",
		"/api/v1/api-keys",
		"/api/v1/settings/panel",
	} {
		if err := checkAPIKeyScopeForRequest(opsScopes, http.MethodPost, takeoverPath); err == nil {
			t.Fatalf("mcp:ops must block panel takeover route %s", takeoverPath)
		}
	}

	// 3. Full admin "*" key
	fullScopes := `["*"]`
	if err := checkAPIKeyScopeForRequest(fullScopes, http.MethodPost, "/api/v1/settings/panel"); err != nil {
		t.Fatalf("* key should allow panel settings, got: %v", err)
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
