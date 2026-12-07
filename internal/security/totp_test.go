package security

import (
	"strings"
	"testing"
	"time"
)

func TestTOTPGenerateVerifyAndSkew(t *testing.T) {
	secret, err := GenerateTOTPSecret()
	if err != nil {
		t.Fatalf("GenerateTOTPSecret: %v", err)
	}
	uri := BuildOTPAuthURI("ZeroPanel", "admin", secret)
	if !strings.HasPrefix(uri, "otpauth://totp/") {
		t.Fatalf("unexpected otpauth URI: %s", uri)
	}

	now := time.Unix(1700000015, 0)
	code, err := GenerateTOTPCode(secret, now)
	if err != nil || len(code) != 6 {
		t.Fatalf("GenerateTOTPCode failed: code=%q err=%v", code, err)
	}

	// Valid at exact timestamp and +30s skew
	if !VerifyTOTPCode(secret, code, now) {
		t.Fatal("expected code to verify at current step")
	}
	if !VerifyTOTPCode(secret, code, now.Add(30*time.Second)) {
		t.Fatal("expected code to verify within +1 step skew")
	}
	// Expired at +90s
	if VerifyTOTPCode(secret, code, now.Add(90*time.Second)) {
		t.Fatal("expected code to fail outside ±1 step window")
	}
}

func TestRecoveryCodesSingleUseConsumption(t *testing.T) {
	plain, hashes, err := GenerateRecoveryCodes(8)
	if err != nil || len(plain) != 8 || len(hashes) != 8 {
		t.Fatalf("GenerateRecoveryCodes failed: %v", err)
	}

	rem, matched := ConsumeRecoveryCode(hashes, plain[3])
	if !matched || len(rem) != 7 {
		t.Fatalf("expected recovery code to match once, matched=%v rem=%d", matched, len(rem))
	}
	if _, matchedAgain := ConsumeRecoveryCode(rem, plain[3]); matchedAgain {
		t.Fatal("expected consumed recovery code to fail on reuse")
	}
}
