package auth

import (
	"bytes"
	"context"
	"crypto"
	"crypto/ecdsa"
	"crypto/ed25519"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/rsa"
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
	"io"
	"math/big"
	"net/http"
	"net/url"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/NotPeppa/ZeroPanel/internal/security"
	"github.com/NotPeppa/ZeroPanel/internal/store"
)

type roundTripFunc func(req *http.Request) (*http.Response, error)

func (f roundTripFunc) RoundTrip(req *http.Request) (*http.Response, error) {
	return f(req)
}

func jsonHTTPResp(status int, v any) *http.Response {
	b, _ := json.Marshal(v)
	h := make(http.Header)
	h.Set("Content-Type", "application/json")
	return &http.Response{
		StatusCode: status,
		Header:     h,
		Body:       io.NopCloser(bytes.NewReader(b)),
	}
}

func TestOIDCFlowPKCEJWKSVerificationAllowlistAndRescue(t *testing.T) {
	ctx := context.Background()
	tmp := t.TempDir()

	st, err := store.Open(filepath.Join(tmp, "panel.db"))
	if err != nil {
		t.Fatalf("store.Open: %v", err)
	}
	defer st.Close()

	mk, err := security.LoadOrCreateSecretKey(filepath.Join(tmp, "secret.key"))
	if err != nil {
		t.Fatalf("LoadOrCreateSecretKey: %v", err)
	}
	sb, err := security.NewSealBox(mk)
	if err != nil {
		t.Fatalf("NewSealBox: %v", err)
	}

	mgr := NewOIDCManager(st, sb)

	// 1. Guardrail: public multi-tenant IdP must require AllowedUsers or AllowedGroups
	if _, err := mgr.SaveConfig(ctx, OIDCConfigInput{
		Enabled:   true,
		IssuerURL: "https://accounts.google.com",
		ClientID:  "google-client-id",
	}); err == nil {
		t.Fatal("expected SaveConfig to reject public IdP without AllowedUsers/AllowedGroups")
	}

	// Generate RSA, P-256 ECDSA, and Ed25519 keys for JWKS verification tests
	rsaPriv, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		t.Fatalf("rsa.GenerateKey: %v", err)
	}
	ecPriv, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatalf("ecdsa.GenerateKey: %v", err)
	}
	edPub, edPriv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatalf("ed25519.GenerateKey: %v", err)
	}

	jwksPayload := jwksDoc{
		Keys: []jwkKey{
			{
				Kty: "RSA",
				Kid: "rsa-1",
				Use: "sig",
				Alg: "RS256",
				N:   base64.RawURLEncoding.EncodeToString(rsaPriv.N.Bytes()),
				E:   base64.RawURLEncoding.EncodeToString(big.NewInt(int64(rsaPriv.E)).Bytes()),
			},
			{
				Kty: "EC",
				Kid: "ec-1",
				Use: "sig",
				Alg: "ES256",
				Crv: "P-256",
				X:   base64.RawURLEncoding.EncodeToString(padBytes(ecPriv.X.Bytes(), 32)),
				Y:   base64.RawURLEncoding.EncodeToString(padBytes(ecPriv.Y.Bytes(), 32)),
			},
			{
				Kty: "OKP",
				Kid: "ed-1",
				Use: "sig",
				Alg: "EdDSA",
				Crv: "Ed25519",
				X:   base64.RawURLEncoding.EncodeToString(edPub),
			},
		},
	}

	var expectedChallenge string
	var expectedNonce string
	currentSignAlg := "RS256"
	userInfoEmail := "admin@example.com"
	userInfoVerified := true

	now := time.Now().UTC()

	mgr.SetHTTPClient(&http.Client{
		Transport: roundTripFunc(func(req *http.Request) (*http.Response, error) {
			switch req.URL.Path {
			case "/application/o/zp/.well-known/openid-configuration":
				return jsonHTTPResp(http.StatusOK, OIDCDiscoveryDoc{
					Issuer:                   "https://sso.internal/application/o/zp/", // Note trailing slash
					AuthorizationEndpoint:    "https://sso.internal/application/o/authorize/",
					TokenEndpoint:            "https://sso.internal/application/o/token/",
					UserInfoEndpoint:         "https://sso.internal/application/o/userinfo/",
					JWKSURI:                  "https://sso.internal/application/o/zp/jwks/",
					TokenEndpointAuthMethods: []string{"client_secret_basic"},
				}), nil

			case "/application/o/zp/jwks/":
				return jsonHTTPResp(http.StatusOK, jwksPayload), nil

			case "/application/o/token/":
				user, pass, ok := req.BasicAuth()
				if !ok || user != "zp-client" || pass != "top-secret-123" {
					t.Fatalf("unexpected BasicAuth: ok=%v user=%q pass=%q", ok, user, pass)
				}
				bodyRaw, _ := io.ReadAll(req.Body)
				vals, _ := url.ParseQuery(string(bodyRaw))
				verifier := vals.Get("code_verifier")
				sum := sha256.Sum256([]byte(verifier))
				gotChallenge := base64.RawURLEncoding.EncodeToString(sum[:])
				if gotChallenge != expectedChallenge {
					t.Fatalf("PKCE S256 mismatch: got %q want %q", gotChallenge, expectedChallenge)
				}

				claims := map[string]any{
					"iss":   "https://sso.internal/application/o/zp/",
					"sub":   "user-uuid-001",
					"aud":   "zp-client",
					"exp":   now.Add(10 * time.Minute).Unix(),
					"iat":   now.Unix(),
					"nonce": expectedNonce,
				}
				idTok := signTestJWT(t, currentSignAlg, claims, rsaPriv, ecPriv, edPriv)
				return jsonHTTPResp(http.StatusOK, map[string]any{
					"access_token": "acc-tok-xyz",
					"id_token":     idTok,
					"token_type":   "Bearer",
				}), nil

			case "/application/o/userinfo/":
				return jsonHTTPResp(http.StatusOK, map[string]any{
					"sub":            "user-uuid-001",
					"email":          userInfoEmail,
					"email_verified": userInfoVerified,
					"groups":         []string{"zeropanel-admins"},
				}), nil

			default:
				return jsonHTTPResp(http.StatusNotFound, map[string]any{"error": "not_found"}), nil
			}
		}),
	})

	// 2. Save valid config (note issuer URL without trailing slash to test normalization)
	view, err := mgr.SaveConfig(ctx, OIDCConfigInput{
		Enabled:              true,
		ProviderName:         "Authentik SSO",
		IssuerURL:            "https://sso.internal/application/o/zp",
		ClientID:             "zp-client",
		ClientSecret:         "top-secret-123",
		AllowedUsers:         "admin@example.com",
		DisablePasswordLogin: true,
	})
	if err != nil {
		t.Fatalf("SaveConfig failed: %v", err)
	}
	if !view.HasClientSecret || !view.DisablePasswordLogin {
		t.Fatalf("unexpected AdminView: %+v", view)
	}
	if pub := mgr.PublicProviders(ctx); !pub.OIDCEnabled || pub.PasswordEnabled {
		t.Fatalf("expected PasswordEnabled=false when DisablePasswordLogin=true, got %+v", pub)
	}

	// 3. Test RS256, ES256, and EdDSA full login flows
	for _, alg := range []string{"RS256", "ES256", "EdDSA"} {
		currentSignAlg = alg
		authURL, state, err := mgr.BeginFlow(ctx, "https://panel.local:9800/entry/api/v1/auth/oidc/callback", "login", now)
		if err != nil {
			t.Fatalf("BeginFlow(%s): %v", alg, err)
		}
		parsedAuth, _ := url.Parse(authURL)
		expectedChallenge = parsedAuth.Query().Get("code_challenge")
		expectedNonce = parsedAuth.Query().Get("nonce")

		id, err := mgr.CompleteFlow(ctx, state, state, "auth-code-"+alg, now)
		if err != nil {
			t.Fatalf("CompleteFlow(%s) failed: %v", alg, err)
		}
		if id.Email != "admin@example.com" || id.Subject != "user-uuid-001" {
			t.Fatalf("unexpected identity (%s): %+v", alg, id)
		}

		// Replay of the exact same state MUST fail immediately
		if _, err := mgr.CompleteFlow(ctx, state, state, "auth-code-"+alg, now); err == nil {
			t.Fatalf("expected state replay to be rejected (%s)", alg)
		}
	}

	// 4. Unverified email or unauthorized user must be blocked
	{
		authURL, state, _ := mgr.BeginFlow(ctx, "https://panel.local:9800/entry/api/v1/auth/oidc/callback", "login", now)
		parsedAuth, _ := url.Parse(authURL)
		expectedChallenge = parsedAuth.Query().Get("code_challenge")
		expectedNonce = parsedAuth.Query().Get("nonce")
		userInfoVerified = false
		if _, err := mgr.CompleteFlow(ctx, state, state, "code-unverified", now); err == nil {
			t.Fatal("expected unverified email to be rejected by AllowedUsers email match")
		}
	}

	// 5. Emergency CLI rescue (`DisableOIDCInStore`) restores local password login immediately
	if err := DisableOIDCInStore(ctx, st); err != nil {
		t.Fatalf("DisableOIDCInStore: %v", err)
	}
	if pub := mgr.PublicProviders(ctx); pub.OIDCEnabled || !pub.PasswordEnabled {
		t.Fatalf("expected OIDC disabled and PasswordEnabled=true after rescue, got %+v", pub)
	}
}

func padBytes(b []byte, size int) []byte {
	if len(b) >= size {
		return b
	}
	out := make([]byte, size)
	copy(out[size-len(b):], b)
	return out
}

func signTestJWT(t *testing.T, alg string, claims map[string]any, rsaPriv *rsa.PrivateKey, ecPriv *ecdsa.PrivateKey, edPriv ed25519.PrivateKey) string {
	t.Helper()
	kidMap := map[string]string{"RS256": "rsa-1", "ES256": "ec-1", "EdDSA": "ed-1"}
	hdrBytes, _ := json.Marshal(map[string]any{"alg": alg, "typ": "JWT", "kid": kidMap[alg]})
	payBytes, _ := json.Marshal(claims)
	signingInput := base64.RawURLEncoding.EncodeToString(hdrBytes) + "." + base64.RawURLEncoding.EncodeToString(payBytes)

	var sig []byte
	switch alg {
	case "RS256":
		h := sha256.Sum256([]byte(signingInput))
		var err error
		sig, err = rsa.SignPKCS1v15(rand.Reader, rsaPriv, crypto.SHA256, h[:])
		if err != nil {
			t.Fatal(err)
		}
	case "ES256":
		h := sha256.Sum256([]byte(signingInput))
		r, s, err := ecdsa.Sign(rand.Reader, ecPriv, h[:])
		if err != nil {
			t.Fatal(err)
		}
		sig = append(padBytes(r.Bytes(), 32), padBytes(s.Bytes(), 32)...)
	case "EdDSA":
		sig = ed25519.Sign(edPriv, []byte(signingInput))
	}
	return signingInput + "." + base64.RawURLEncoding.EncodeToString(sig)
}

func TestSplitAllowList(t *testing.T) {
	got := splitAllowList("admin@example.com, ops@example.com\nsub-123 ; root")
	if strings.Join(got, "|") != "admin@example.com|ops@example.com|sub-123|root" {
		t.Fatalf("unexpected splitAllowList: %+v", got)
	}
}
