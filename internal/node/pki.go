package node

import (
	"crypto"
	"crypto/ecdsa"
	"crypto/ed25519"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/sha256"
	"crypto/subtle"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/base64"
	"encoding/hex"
	"encoding/pem"
	"errors"
	"fmt"
	"math/big"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"time"
)

const ProtocolVersion = 1

const (
	HeaderTunnelNodeID          = "X-ZP-Tunnel-Node"
	HeaderTunnelCertB64         = "X-ZP-Tunnel-Cert"
	HeaderTunnelProof           = "X-ZP-Tunnel-Proof"
	HeaderTunnelAgentVer        = "X-ZP-Tunnel-Version"
	HeaderTunnelProtoVer        = "X-ZP-Tunnel-Proto"
	HeaderTunnelMasterProof     = "X-ZP-Master-Proof"
	HeaderTunnelMasterCertProof = "X-ZP-Master-Cert-Proof"
	HeaderEnrollToken           = "X-ZP-Enroll-Token"
	HeaderStealthAgentRoute     = "X-ZP-Stealth-Route"
)

// EnsureClusterCA loads or generates the Master's built-in ECDSA P-256 Cluster CA (§15.2).
func EnsureClusterCA(caCertPath, caKeyPath string) (*x509.Certificate, crypto.Signer, []byte, error) {
	if certPEM, err1 := os.ReadFile(caCertPath); err1 == nil {
		if keyPEM, err2 := os.ReadFile(caKeyPath); err2 == nil {
			cert, key, err := parseCertAndKey(certPEM, keyPEM)
			if err == nil {
				return cert, key, certPEM, nil
			}
		}
	}

	if err := os.MkdirAll(filepath.Dir(caCertPath), 0o750); err != nil {
		return nil, nil, nil, err
	}
	if err := os.MkdirAll(filepath.Dir(caKeyPath), 0o700); err != nil {
		return nil, nil, nil, err
	}

	priv, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		return nil, nil, nil, err
	}
	serial, err := randSerial()
	if err != nil {
		return nil, nil, nil, err
	}

	now := time.Now().UTC()
	tmpl := &x509.Certificate{
		SerialNumber: serial,
		Subject: pkix.Name{
			Organization: []string{"ZeroPanel Cluster Authority"},
			CommonName:   "ZeroPanel Root CA",
		},
		NotBefore:             now.Add(-5 * time.Minute),
		NotAfter:              now.AddDate(10, 0, 0),
		KeyUsage:              x509.KeyUsageCertSign | x509.KeyUsageCRLSign | x509.KeyUsageDigitalSignature,
		BasicConstraintsValid: true,
		IsCA:                  true,
		MaxPathLen:            1,
	}

	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, &priv.PublicKey, priv)
	if err != nil {
		return nil, nil, nil, err
	}
	cert, err := x509.ParseCertificate(der)
	if err != nil {
		return nil, nil, nil, err
	}

	certPEM := pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der})
	keyDER, err := x509.MarshalECPrivateKey(priv)
	if err != nil {
		return nil, nil, nil, err
	}
	keyPEM := pem.EncodeToMemory(&pem.Block{Type: "EC PRIVATE KEY", Bytes: keyDER})

	if err := os.WriteFile(caKeyPath, keyPEM, 0o600); err != nil {
		return nil, nil, nil, err
	}
	if err := os.WriteFile(caCertPath, certPEM, 0o644); err != nil {
		return nil, nil, nil, err
	}
	return cert, priv, certPEM, nil
}

// GenerateAgentCSR creates a new ECDSA P-256 private key and X.509 CSR for `zp node join` (§15.2).
func GenerateAgentCSR(hostname string) (csrPEM []byte, keyPEM []byte, err error) {
	priv, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		return nil, nil, err
	}
	csrTmpl := &x509.CertificateRequest{
		Subject: pkix.Name{
			Organization: []string{"ZeroPanel Agent"},
			CommonName:   hostname,
		},
	}
	csrDER, err := x509.CreateCertificateRequest(rand.Reader, csrTmpl, priv)
	if err != nil {
		return nil, nil, err
	}
	keyDER, err := x509.MarshalECPrivateKey(priv)
	if err != nil {
		return nil, nil, err
	}
	return pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE REQUEST", Bytes: csrDER}),
		pem.EncodeToMemory(&pem.Block{Type: "EC PRIVATE KEY", Bytes: keyDER}),
		nil
}

// SignAgentCSR verifies an Agent's CSR and signs a client mTLS certificate bound to nodeID (§15.2).
func SignAgentCSR(csrPEM []byte, nodeID string, caCert *x509.Certificate, caKey crypto.Signer) (certPEM []byte, serialHex string, err error) {
	block, _ := pem.Decode(csrPEM)
	if block == nil || block.Type != "CERTIFICATE REQUEST" {
		return nil, "", errors.New("无效的 CSR PEM 格式")
	}
	csr, err := x509.ParseCertificateRequest(block.Bytes)
	if err != nil {
		return nil, "", fmt.Errorf("解析 CSR 失败: %w", err)
	}
	if err := csr.CheckSignature(); err != nil {
		return nil, "", fmt.Errorf("CSR 签名校验未通过: %w", err)
	}

	serial, err := randSerial()
	if err != nil {
		return nil, "", err
	}
	now := time.Now().UTC()
	leaf := &x509.Certificate{
		SerialNumber: serial,
		Subject: pkix.Name{
			Organization: []string{"ZeroPanel Agent"},
			CommonName:   nodeID,
		},
		NotBefore:   now.Add(-5 * time.Minute),
		NotAfter:    now.AddDate(5, 0, 0),
		KeyUsage:    x509.KeyUsageDigitalSignature | x509.KeyUsageKeyEncipherment,
		ExtKeyUsage: []x509.ExtKeyUsage{x509.ExtKeyUsageClientAuth},
	}

	der, err := x509.CreateCertificate(rand.Reader, leaf, caCert, csr.PublicKey, caKey)
	if err != nil {
		return nil, "", err
	}
	serialHex = hex.EncodeToString(serial.Bytes())
	return pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der}), serialHex, nil
}

// BuildTunnelHandshakeHeaders produces CA-bound client certificate + ECDSA proof-of-possession headers for `/_tunnel/ws`.
func BuildTunnelHandshakeHeaders(nodeID, agentVersion string, certPEM, keyPEM []byte) (map[string]string, error) {
	return BuildTunnelHandshakeHeadersAt(nodeID, agentVersion, certPEM, keyPEM, time.Now())
}

// BuildTunnelHandshakeHeadersAt signs `/_tunnel/ws` proof-of-possession headers at a caller-supplied reference time
// (allowing Agents on clock-drifted VMs to apply an HTTP `Date`-derived offset without weakening Master's ±60s replay window).
func BuildTunnelHandshakeHeadersAt(nodeID, agentVersion string, certPEM, keyPEM []byte, signTime time.Time) (map[string]string, error) {
	return buildAgentProofHeaders(nodeID, agentVersion, certPEM, keyPEM, signTime, "zp-tunnel-v1")
}

func buildAgentProofHeaders(nodeID, agentVersion string, certPEM, keyPEM []byte, signTime time.Time, purpose string) (map[string]string, error) {
	cert, signer, err := parseCertAndKey(certPEM, keyPEM)
	if err != nil {
		return nil, err
	}
	ecKey, ok := signer.(*ecdsa.PrivateKey)
	if !ok {
		return nil, errors.New("agent private key must be ECDSA")
	}

	nonceBuf := make([]byte, 12)
	if _, err := rand.Read(nonceBuf); err != nil {
		return nil, err
	}
	if signTime.IsZero() {
		signTime = time.Now()
	}
	tsStr := strconv.FormatInt(signTime.Unix(), 10)
	nonceHex := hex.EncodeToString(nonceBuf)
	msg := fmt.Sprintf("%s|%s|%s|%s", purpose, nodeID, tsStr, nonceHex)
	digest := sha256.Sum256([]byte(msg))
	sig, err := ecdsa.SignASN1(rand.Reader, ecKey, digest[:])
	if err != nil {
		return nil, err
	}

	return map[string]string{
		HeaderTunnelNodeID:   nodeID,
		HeaderTunnelCertB64:  base64.StdEncoding.EncodeToString(cert.Raw),
		HeaderTunnelProof:    tsStr + "." + nonceHex + "." + base64.RawURLEncoding.EncodeToString(sig),
		HeaderTunnelAgentVer: agentVersion,
		HeaderTunnelProtoVer: strconv.Itoa(ProtocolVersion),
	}, nil
}

// VerifyTunnelHandshake verifies the Agent's CA-signed client certificate, CN==nodeID, and ECDSA proof-of-possession.
func VerifyTunnelHandshake(nodeID, certB64, proof string, caCertPEM []byte, now time.Time) (serialHex string, err error) {
	return verifyAgentProof(nodeID, certB64, proof, caCertPEM, now, "zp-tunnel-v1")
}

const masterChallengePurpose = "zp-master-challenge-request-v1"

func VerifyMasterChallengeRequest(nodeID, certB64, proof string, caCertPEM []byte, now time.Time) (string, error) {
	return verifyAgentProof(nodeID, certB64, proof, caCertPEM, now, masterChallengePurpose)
}

func MasterChallengeMessage(nodeID, proof, fingerprint string) []byte {
	return []byte("zp-master-challenge-response-v1|" + nodeID + "|" + proof + "|" + fingerprint)
}

func verifyAgentProof(nodeID, certB64, proof string, caCertPEM []byte, now time.Time, purpose string) (serialHex string, err error) {
	if nodeID == "" || certB64 == "" || proof == "" {
		return "", errors.New("missing tunnel authentication headers")
	}
	certDER, err := base64.StdEncoding.DecodeString(certB64)
	if err != nil {
		return "", errors.New("invalid tunnel client certificate encoding")
	}
	leafCert, err := x509.ParseCertificate(certDER)
	if err != nil {
		return "", errors.New("invalid tunnel client certificate")
	}
	if leafCert.Subject.CommonName != nodeID {
		return "", errors.New("client certificate CN does not match node ID")
	}

	roots := x509.NewCertPool()
	if !roots.AppendCertsFromPEM(caCertPEM) {
		return "", errors.New("cluster CA not initialized")
	}
	if _, err := leafCert.Verify(x509.VerifyOptions{
		Roots:       roots,
		CurrentTime: now,
		KeyUsages:   []x509.ExtKeyUsage{x509.ExtKeyUsageClientAuth},
	}); err != nil {
		return "", fmt.Errorf("client certificate verification failed: %w", err)
	}

	parts := strings.Split(proof, ".")
	if len(parts) != 3 {
		return "", errors.New("invalid tunnel proof format")
	}
	ts, err := strconv.ParseInt(parts[0], 10, 64)
	if err != nil {
		return "", errors.New("invalid tunnel proof timestamp")
	}
	diff := now.Unix() - ts
	if diff < -60 || diff > 60 {
		return "", errors.New("tunnel proof timestamp expired")
	}
	sig, err := base64.RawURLEncoding.DecodeString(parts[2])
	if err != nil {
		return "", errors.New("invalid tunnel proof signature encoding")
	}
	ecPub, ok := leafCert.PublicKey.(*ecdsa.PublicKey)
	if !ok {
		return "", errors.New("client certificate public key is not ECDSA")
	}
	msg := fmt.Sprintf("%s|%s|%s|%s", purpose, nodeID, parts[0], parts[1])
	digest := sha256.Sum256([]byte(msg))
	if !ecdsa.VerifyASN1(ecPub, digest[:], sig) {
		return "", errors.New("tunnel proof signature invalid")
	}

	return hex.EncodeToString(leafCert.SerialNumber.Bytes()), nil
}

func parseCertAndKey(certPEM, keyPEM []byte) (*x509.Certificate, crypto.Signer, error) {
	cBlock, _ := pem.Decode(certPEM)
	if cBlock == nil {
		return nil, nil, errors.New("invalid cert PEM")
	}
	cert, err := x509.ParseCertificate(cBlock.Bytes)
	if err != nil {
		return nil, nil, err
	}
	kBlock, _ := pem.Decode(keyPEM)
	if kBlock == nil {
		return nil, nil, errors.New("invalid key PEM")
	}
	if ecKey, err := x509.ParseECPrivateKey(kBlock.Bytes); err == nil {
		return cert, ecKey, nil
	}
	anyKey, err := x509.ParsePKCS8PrivateKey(kBlock.Bytes)
	if err != nil {
		return nil, nil, err
	}
	signer, ok := anyKey.(crypto.Signer)
	if !ok {
		return nil, nil, errors.New("unsupported private key type")
	}
	return cert, signer, nil
}

func randSerial() (*big.Int, error) {
	limit := new(big.Int).Lsh(big.NewInt(1), 128)
	return rand.Int(rand.Reader, limit)
}

// NormalizeCertFingerprint validates and normalizes a SHA-256 certificate fingerprint to 64 lowercase hex characters.
func NormalizeCertFingerprint(raw string) (string, error) {
	s := strings.TrimSpace(raw)
	if strings.HasPrefix(strings.ToLower(s), "sha256:") {
		s = s[len("sha256:"):]
	}
	s = strings.ReplaceAll(s, ":", "")
	s = strings.ToLower(strings.TrimSpace(s))
	if len(s) != 64 {
		return "", errors.New("无效的 SHA-256 证书指纹（应为 64 位十六进制字符串）")
	}
	if _, err := hex.DecodeString(s); err != nil {
		return "", errors.New("无效的 SHA-256 证书指纹编码")
	}
	return s, nil
}

// CertDERFingerprintHex returns the lowercase SHA-256 hex digest of a DER-encoded X.509 certificate.
func CertDERFingerprintHex(der []byte) string {
	sum := sha256.Sum256(der)
	return hex.EncodeToString(sum[:])
}

// CertFileSHA256Fingerprint reads the first CERTIFICATE PEM block from path and returns its SHA-256 hex digest.
func CertFileSHA256Fingerprint(certPath string) (string, error) {
	raw, err := os.ReadFile(certPath)
	if err != nil {
		return "", err
	}
	rest := raw
	for len(rest) > 0 {
		var blk *pem.Block
		blk, rest = pem.Decode(rest)
		if blk == nil {
			break
		}
		if blk.Type == "CERTIFICATE" && len(blk.Bytes) > 0 {
			return CertDERFingerprintHex(blk.Bytes), nil
		}
	}
	return "", errors.New("no CERTIFICATE PEM block found")
}

// VerifyPinnedCertFingerprint returns a tls.Config.VerifyPeerCertificate callback that pins the leaf certificate SHA-256 digest.
func VerifyPinnedCertFingerprint(expectedHex string) func(rawCerts [][]byte, _ [][]*x509.Certificate) error {
	return func(rawCerts [][]byte, _ [][]*x509.Certificate) error {
		if len(rawCerts) == 0 {
			return errors.New("master did not present a TLS certificate")
		}
		got := CertDERFingerprintHex(rawCerts[0])
		if subtle.ConstantTimeCompare([]byte(got), []byte(expectedHex)) != 1 {
			return fmt.Errorf("master TLS certificate fingerprint mismatch (got %s)", got)
		}
		return nil
	}
}

// MasterTunnelProofMessage builds the domain-separated payload signed by Master's Ed25519 identity key.
// When certFingerprint is non-empty, the signature channel-binds the handshake to Master's active TLS leaf certificate.
func MasterTunnelProofMessage(nodeID, agentProof, certFingerprint string) []byte {
	if certFingerprint != "" {
		return []byte(fmt.Sprintf("zp-master-cert-v1|%s|%s|%s", nodeID, agentProof, strings.ToLower(certFingerprint)))
	}
	return []byte(fmt.Sprintf("zp-master-v1|%s|%s", nodeID, agentProof))
}

// VerifyMasterTunnelProof verifies Master's Ed25519 mutual-auth handshake proof.
func VerifyMasterTunnelProof(masterPub ed25519.PublicKey, nodeID, agentProof, certFingerprint, sigB64 string) error {
	if len(masterPub) != ed25519.PublicKeySize {
		return errors.New("missing master identity public key")
	}
	sig, err := base64.RawURLEncoding.DecodeString(strings.TrimSpace(sigB64))
	if err != nil || len(sig) != ed25519.SignatureSize {
		return errors.New("invalid master proof signature encoding")
	}
	msg := MasterTunnelProofMessage(nodeID, agentProof, certFingerprint)
	if !ed25519.Verify(masterPub, msg, sig) {
		return errors.New("master tunnel proof signature verification failed")
	}
	return nil
}
