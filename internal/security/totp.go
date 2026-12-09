package security

import (
	"crypto/hmac"
	"crypto/rand"
	"crypto/sha1"
	"crypto/subtle"
	"encoding/base32"
	"encoding/binary"
	"errors"
	"fmt"
	"math/big"
	"net/url"
	"strings"
	"time"
)

const (
	totpPeriodSec = 30
	totpDigits    = 6
)

var b32NoPad = base32.StdEncoding.WithPadding(base32.NoPadding)

// GenerateTOTPSecret generates a 160-bit (20-byte) random Base32 secret per RFC 6238 / RFC 4226.
func GenerateTOTPSecret() (string, error) {
	raw := make([]byte, 20)
	if _, err := rand.Read(raw); err != nil {
		return "", err
	}
	return b32NoPad.EncodeToString(raw), nil
}

// BuildOTPAuthURI builds a standard otpauth://totp/... URI compatible with Google/Microsoft Authenticator, 1Password, etc.
func BuildOTPAuthURI(issuer, accountName, base32Secret string) string {
	if issuer == "" {
		issuer = "ZeroPanel"
	}
	label := url.PathEscape(issuer + ":" + accountName)
	q := url.Values{}
	q.Set("secret", strings.ToUpper(strings.TrimSpace(base32Secret)))
	q.Set("issuer", issuer)
	q.Set("algorithm", "SHA1")
	q.Set("digits", "6")
	q.Set("period", "30")
	return fmt.Sprintf("otpauth://totp/%s?%s", label, q.Encode())
}

// GenerateTOTPCode computes the 6-digit TOTP code at timestamp t.
func GenerateTOTPCode(base32Secret string, t time.Time) (string, error) {
	cleaned := strings.ToUpper(strings.ReplaceAll(strings.TrimSpace(base32Secret), " ", ""))
	cleaned = strings.TrimRight(cleaned, "=")
	key, err := b32NoPad.DecodeString(cleaned)
	if err != nil {
		return "", fmt.Errorf("invalid base32 TOTP secret: %w", err)
	}
	counter := uint64(t.Unix() / totpPeriodSec)
	return hotp(key, counter), nil
}

// VerifyTOTPCode validates a 6-digit TOTP code allowing ±1 time step (±30s clock skew).
func VerifyTOTPCode(base32Secret, code string, now time.Time) bool {
	_, ok := VerifyTOTPCodeStep(base32Secret, code, now)
	return ok
}

// VerifyTOTPCodeStep validates a 6-digit TOTP code allowing ±1 time step and returns the matched 30s time step counter for replay protection.
func VerifyTOTPCodeStep(base32Secret, code string, now time.Time) (int64, bool) {
	code = strings.TrimSpace(code)
	if len(code) != totpDigits {
		return 0, false
	}
	cleaned := strings.ToUpper(strings.ReplaceAll(strings.TrimSpace(base32Secret), " ", ""))
	cleaned = strings.TrimRight(cleaned, "=")
	key, err := b32NoPad.DecodeString(cleaned)
	if err != nil {
		return 0, false
	}

	baseCounter := int64(now.Unix() / totpPeriodSec)
	for offset := int64(-1); offset <= 1; offset++ {
		step := baseCounter + offset
		if step < 0 {
			continue
		}
		candidate := hotp(key, uint64(step))
		if subtle.ConstantTimeCompare([]byte(candidate), []byte(code)) == 1 {
			return step, true
		}
	}
	return 0, false
}

func hotp(key []byte, counter uint64) string {
	var buf [8]byte
	binary.BigEndian.PutUint64(buf[:], counter)

	mac := hmac.New(sha1.New, key)
	mac.Write(buf[:])
	sum := mac.Sum(nil)

	offset := sum[len(sum)-1] & 0x0f
	binCode := (uint32(sum[offset]&0x7f) << 24) |
		(uint32(sum[offset+1]) << 16) |
		(uint32(sum[offset+2]) << 8) |
		uint32(sum[offset+3])

	otp := binCode % 1_000_000
	return fmt.Sprintf("%06d", otp)
}

// GenerateRecoveryCodes creates count single-use recovery codes (format XXXX-XXXX) and their SHA-256 hashes.
func GenerateRecoveryCodes(count int) (plain []string, hashes []string, err error) {
	if count <= 0 {
		count = 8
	}
	const alphabet = "23456789ABCDEFGHJKLMNPQRSTUVWXYZ"
	max := big.NewInt(int64(len(alphabet)))

	plain = make([]string, 0, count)
	hashes = make([]string, 0, count)
	for i := 0; i < count; i++ {
		raw := make([]byte, 8)
		for j := range raw {
			n, err := rand.Int(rand.Reader, max)
			if err != nil {
				return nil, nil, err
			}
			raw[j] = alphabet[n.Int64()]
		}
		formatted := string(raw[:4]) + "-" + string(raw[4:])
		plain = append(plain, formatted)
		hashes = append(hashes, SHA256Hex(NormalizeRecoveryCode(formatted)))
	}
	return plain, hashes, nil
}

func NormalizeRecoveryCode(code string) string {
	s := strings.ToUpper(strings.TrimSpace(code))
	s = strings.ReplaceAll(s, "-", "")
	s = strings.ReplaceAll(s, " ", "")
	return s
}

// ConsumeRecoveryCode checks if candidate matches one of the stored hashes and returns the remaining hashes.
func ConsumeRecoveryCode(storedHashes []string, candidate string) (remaining []string, matched bool) {
	norm := NormalizeRecoveryCode(candidate)
	if len(norm) < 6 {
		return storedHashes, false
	}
	targetHash := SHA256Hex(norm)
	remaining = make([]string, 0, len(storedHashes))
	for _, h := range storedHashes {
		if !matched && subtle.ConstantTimeCompare([]byte(h), []byte(targetHash)) == 1 {
			matched = true
			continue
		}
		remaining = append(remaining, h)
	}
	return remaining, matched
}

var ErrInvalidTOTP = errors.New("验证码无效或已过期")
