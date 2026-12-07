package ipc

import (
	"crypto/ed25519"
	"crypto/rand"
	"errors"
	"testing"
	"time"
)

func TestIdentityTokenSignVerifyAndAntiReplay(t *testing.T) {
	pub, priv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	issuer := NewTokenIssuer(priv)
	verifier := NewTokenVerifier(pub, "local")

	now := time.Now()
	tok, err := issuer.Issue(IdentityClaims{
		RequestID: "req-001",
		NodeID:    "local",
		UserID:    1,
		Username:  "admin",
		SessionID: "sess-1",
		Method:    "POST",
		Path:      "/api/v1/auth/password",
		ClientIP:  "127.0.0.1",
	}, now)
	if err != nil {
		t.Fatalf("Issue: %v", err)
	}

	// Wrong method must fail
	if _, err := verifier.Verify(tok, "GET", "/api/v1/auth/password", now); !errors.Is(err, ErrScopeMismatch) {
		t.Fatalf("expected method mismatch error, got %v", err)
	}

	// First valid verification succeeds
	claims, err := verifier.Verify(tok, "POST", "/api/v1/auth/password", now)
	if err != nil || claims.Username != "admin" {
		t.Fatalf("Verify failed: %v", err)
	}

	// Replay of exact same token must be rejected
	if _, err := verifier.Verify(tok, "POST", "/api/v1/auth/password", now); !errors.Is(err, ErrReplayedToken) {
		t.Fatalf("expected ErrReplayedToken, got %v", err)
	}

	// Expired token (> 30s) must be rejected
	tok2, _ := issuer.Issue(IdentityClaims{
		RequestID: "req-002",
		NodeID:    "local",
		UserID:    1,
		Username:  "admin",
		Method:    "GET",
		Path:      "/api/v1/auth/me",
	}, now)
	if _, err := verifier.Verify(tok2, "GET", "/api/v1/auth/me", now.Add(31*time.Second)); !errors.Is(err, ErrExpiredToken) {
		t.Fatalf("expected ErrExpiredToken, got %v", err)
	}
}
