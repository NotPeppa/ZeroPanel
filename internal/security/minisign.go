package security

import (
	"bytes"
	"crypto/ed25519"
	"crypto/rand"
	"encoding/base64"
	"errors"
	"fmt"
	"strings"

	"golang.org/x/crypto/blake2b"
)

var (
	ErrMinisignInvalidPubKey = errors.New("无效的 Minisign 公钥格式")
	ErrMinisignInvalidSig    = errors.New("无效的 Minisign 签名格式")
	ErrMinisignKeyIDMismatch = errors.New("Minisign 签名密钥 ID 与内置公钥不匹配")
	ErrMinisignVerifyFailed  = errors.New("Minisign 签名校验失败，拒绝安装未受信任的二进制")
)

// GenerateMinisignKeyPair generates a standard Minisign Ed25519 keypair (compatible with minisign format).
func GenerateMinisignKeyPair() (pubText string, keyID [8]byte, priv ed25519.PrivateKey, err error) {
	pub, privKey, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		return "", keyID, nil, err
	}
	if _, err := rand.Read(keyID[:]); err != nil {
		return "", keyID, nil, err
	}
	var raw [42]byte
	raw[0] = 'E'
	raw[1] = 'd'
	copy(raw[2:10], keyID[:])
	copy(raw[10:42], pub)
	b64 := base64.StdEncoding.EncodeToString(raw[:])
	return fmt.Sprintf("untrusted comment: zeropanel minisign public key\n%s\n", b64), keyID, privKey, nil
}

// ParseMinisignPublicKey parses either a 1-line ("RW...") or 2-line Minisign public key.
func ParseMinisignPublicKey(pubText string) ([8]byte, ed25519.PublicKey, error) {
	var keyID [8]byte
	lines := nonEmptyLines(pubText)
	if len(lines) == 0 {
		return keyID, nil, ErrMinisignInvalidPubKey
	}
	b64Line := lines[len(lines)-1]
	raw, err := base64.StdEncoding.DecodeString(strings.TrimSpace(b64Line))
	if err != nil || len(raw) != 42 {
		return keyID, nil, ErrMinisignInvalidPubKey
	}
	if raw[0] != 'E' || raw[1] != 'd' {
		return keyID, nil, ErrMinisignInvalidPubKey
	}
	copy(keyID[:], raw[2:10])
	pub := make(ed25519.PublicKey, ed25519.PublicKeySize)
	copy(pub, raw[10:42])
	return keyID, pub, nil
}

// SignMinisign creates a standard prehashed ("ED" BLAKE2b-512) 4-line .minisig signature.
func SignMinisign(data []byte, keyID [8]byte, priv ed25519.PrivateKey, trustedComment string) (string, error) {
	if len(priv) != ed25519.PrivateKeySize {
		return "", errors.New("invalid ed25519 private key")
	}
	if strings.ContainsAny(trustedComment, "\r\n") {
		return "", errors.New("trusted comment cannot contain newlines")
	}
	digest := blake2b.Sum512(data)
	sig := ed25519.Sign(priv, digest[:])

	var sigBin [74]byte
	sigBin[0] = 'E'
	sigBin[1] = 'D' // Prehashed BLAKE2b-512
	copy(sigBin[2:10], keyID[:])
	copy(sigBin[10:74], sig)

	globalPayload := make([]byte, 0, len(sig)+len(trustedComment))
	globalPayload = append(globalPayload, sig...)
	globalPayload = append(globalPayload, []byte(trustedComment)...)
	globalSig := ed25519.Sign(priv, globalPayload)

	var out strings.Builder
	out.WriteString("untrusted comment: signature from zeropanel release key\n")
	out.WriteString(base64.StdEncoding.EncodeToString(sigBin[:]) + "\n")
	out.WriteString("trusted comment: " + trustedComment + "\n")
	out.WriteString(base64.StdEncoding.EncodeToString(globalSig) + "\n")
	return out.String(), nil
}

// VerifyMinisign verifies a 4-line .minisig signature against data and pubText (§10.5 & §11).
func VerifyMinisign(data []byte, sigText string, pubText string) (string, error) {
	expectedKeyID, pubKey, err := ParseMinisignPublicKey(pubText)
	if err != nil {
		return "", err
	}

	lines := nonEmptyLines(sigText)
	if len(lines) < 4 {
		return "", ErrMinisignInvalidSig
	}
	if !strings.HasPrefix(lines[0], "untrusted comment:") {
		return "", ErrMinisignInvalidSig
	}
	sigBin, err := base64.StdEncoding.DecodeString(strings.TrimSpace(lines[1]))
	if err != nil || len(sigBin) != 74 {
		return "", ErrMinisignInvalidSig
	}

	alg0, alg1 := sigBin[0], sigBin[1]
	if alg0 != 'E' || (alg1 != 'D' && alg1 != 'd') {
		return "", ErrMinisignInvalidSig
	}
	if !bytes.Equal(sigBin[2:10], expectedKeyID[:]) {
		return "", ErrMinisignKeyIDMismatch
	}
	sig := sigBin[10:74]

	const trustedPrefix = "trusted comment: "
	if !strings.HasPrefix(lines[2], trustedPrefix) {
		return "", ErrMinisignInvalidSig
	}
	trustedComment := strings.TrimPrefix(lines[2], trustedPrefix)

	globalSig, err := base64.StdEncoding.DecodeString(strings.TrimSpace(lines[3]))
	if err != nil || len(globalSig) != ed25519.SignatureSize {
		return "", ErrMinisignInvalidSig
	}

	var signedMsg []byte
	if alg1 == 'D' {
		digest := blake2b.Sum512(data)
		signedMsg = digest[:]
	} else {
		signedMsg = data
	}
	if !ed25519.Verify(pubKey, signedMsg, sig) {
		return "", ErrMinisignVerifyFailed
	}

	globalPayload := make([]byte, 0, len(sig)+len(trustedComment))
	globalPayload = append(globalPayload, sig...)
	globalPayload = append(globalPayload, []byte(trustedComment)...)
	if !ed25519.Verify(pubKey, globalPayload, globalSig) {
		return "", ErrMinisignVerifyFailed
	}

	return trustedComment, nil
}

func nonEmptyLines(s string) []string {
	var out []string
	for _, raw := range strings.Split(strings.ReplaceAll(s, "\r\n", "\n"), "\n") {
		if strings.TrimSpace(raw) != "" {
			out = append(out, raw)
		}
	}
	return out
}
