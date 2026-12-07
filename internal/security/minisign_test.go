package security

import (
	"errors"
	"strings"
	"testing"
)

func TestMinisignSignVerifyAndTamperRejection(t *testing.T) {
	pubText, keyID, priv, err := GenerateMinisignKeyPair()
	if err != nil {
		t.Fatalf("GenerateMinisignKeyPair failed: %v", err)
	}

	payload := []byte("fake-zp-static-binary-payload-v0.2.0")
	trusted := "file:zp-linux-amd64\tv0.2.0"
	sigText, err := SignMinisign(payload, keyID, priv, trusted)
	if err != nil {
		t.Fatalf("SignMinisign failed: %v", err)
	}

	gotComment, err := VerifyMinisign(payload, sigText, pubText)
	if err != nil {
		t.Fatalf("VerifyMinisign valid signature failed: %v", err)
	}
	if gotComment != trusted {
		t.Fatalf("trusted comment = %q, want %q", gotComment, trusted)
	}

	// 1. Tamper binary payload -> must reject
	tampered := append([]byte{}, payload...)
	tampered[0] ^= 0xff
	if _, err := VerifyMinisign(tampered, sigText, pubText); !errors.Is(err, ErrMinisignVerifyFailed) {
		t.Fatalf("expected ErrMinisignVerifyFailed on tampered payload, got %v", err)
	}

	// 2. Tamper trusted comment -> global signature check must reject
	tamperedCommentSig := strings.Replace(sigText, "v0.2.0", "v9.9.9", 1)
	if _, err := VerifyMinisign(payload, tamperedCommentSig, pubText); !errors.Is(err, ErrMinisignVerifyFailed) {
		t.Fatalf("expected ErrMinisignVerifyFailed on tampered trusted comment, got %v", err)
	}

	// 3. Wrong public key -> KeyID mismatch
	otherPub, _, _, err := GenerateMinisignKeyPair()
	if err != nil {
		t.Fatal(err)
	}
	if _, err := VerifyMinisign(payload, sigText, otherPub); !errors.Is(err, ErrMinisignKeyIDMismatch) {
		t.Fatalf("expected ErrMinisignKeyIDMismatch on wrong public key, got %v", err)
	}
}
