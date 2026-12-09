package node

import (
	"crypto/ecdsa"
	"crypto/ed25519"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/base64"
	"encoding/json"
	"encoding/pem"
	"math/big"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"sync/atomic"
	"testing"
	"time"

	"github.com/NotPeppa/ZeroPanel/internal/config"
)

func TestCertFingerprintPinning(t *testing.T) {
	genDER := func(cn string) []byte {
		priv, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
		if err != nil {
			t.Fatal(err)
		}
		tmpl := &x509.Certificate{
			SerialNumber: big.NewInt(1),
			Subject:      pkix.Name{CommonName: cn},
			NotBefore:    time.Now().Add(-time.Hour),
			NotAfter:     time.Now().Add(time.Hour),
		}
		der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, &priv.PublicKey, priv)
		if err != nil {
			t.Fatal(err)
		}
		return der
	}

	goodDER := genDER("master.local")
	rogueDER := genDER("mitm.local")

	fp := CertDERFingerprintHex(goodDER)
	norm, err := NormalizeCertFingerprint("SHA256:" + fp[:32] + ":" + fp[32:])
	if err != nil || norm != fp {
		t.Fatalf("NormalizeCertFingerprint failed: norm=%q err=%v", norm, err)
	}
	if _, err := NormalizeCertFingerprint("not-a-valid-hex"); err == nil {
		t.Fatal("expected invalid fingerprint to be rejected")
	}

	verify := VerifyPinnedCertFingerprint(norm)
	if err := verify([][]byte{goodDER}, nil); err != nil {
		t.Fatalf("expected matching certificate accepted, got %v", err)
	}
	if err := verify([][]byte{rogueDER}, nil); err == nil {
		t.Fatal("expected mismatched MITM certificate rejected")
	}
	if err := verify(nil, nil); err == nil {
		t.Fatal("expected empty peer cert chain rejected")
	}
}

func TestMasterMutualProofAndCertRotationDefeatsMITM(t *testing.T) {
	masterPub, masterPriv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	nodeID := "node-abc12345"
	agentProof := "1733740000.randomnonce.agentsig"
	oldCertFP := CertDERFingerprintHex([]byte("master-self-signed-v1"))
	rotatedCertFP := CertDERFingerprintHex([]byte("master-self-signed-v2"))
	mitmCertFP := CertDERFingerprintHex([]byte("attacker-mitm-cert"))

	// 1. Plain Master identity proof succeeds for matching nodeID + agentProof
	sig1 := base64.RawURLEncoding.EncodeToString(ed25519.Sign(masterPriv, MasterTunnelProofMessage(nodeID, agentProof, "")))
	if err := VerifyMasterTunnelProof(masterPub, nodeID, agentProof, "", sig1); err != nil {
		t.Fatalf("expected valid master proof accepted, got: %v", err)
	}
	if err := VerifyMasterTunnelProof(masterPub, "node-other", agentProof, "", sig1); err == nil {
		t.Fatal("expected master proof rejected for mismatched nodeID")
	}

	// 2. Channel-bound cert proof: succeeds after Master rotates self-signed cert (v1 -> v2)
	sigV1 := base64.RawURLEncoding.EncodeToString(ed25519.Sign(masterPriv, MasterTunnelProofMessage(nodeID, agentProof, oldCertFP)))
	if err := VerifyMasterTunnelProof(masterPub, nodeID, agentProof, oldCertFP, sigV1); err != nil {
		t.Fatalf("expected v1 cert proof accepted, got: %v", err)
	}
	sigV2 := base64.RawURLEncoding.EncodeToString(ed25519.Sign(masterPriv, MasterTunnelProofMessage(nodeID, agentProof, rotatedCertFP)))
	if err := VerifyMasterTunnelProof(masterPub, nodeID, agentProof, rotatedCertFP, sigV2); err != nil {
		t.Fatalf("expected rotated v2 cert proof accepted seamlessly, got: %v", err)
	}

	// 3. MITM relay attack: attacker relays real Master's sigV2 over attacker's own TLS cert -> MUST fail!
	if err := VerifyMasterTunnelProof(masterPub, nodeID, agentProof, mitmCertFP, sigV2); err == nil {
		t.Fatal("expected MITM relayed cert proof to fail channel binding verification")
	}
}

func TestAgentAuthenticatesMasterBeforeSendingTunnelProof(t *testing.T) {
	tmp := t.TempDir()
	caCert, caKey, caPEM, err := EnsureClusterCA(filepath.Join(tmp, "ca.crt"), filepath.Join(tmp, "ca.key"))
	if err != nil {
		t.Fatal(err)
	}
	masterPub, masterKey, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	cfg := &config.Config{Paths: config.PathsConfig{DataDir: tmp}}
	cfg.Node.ID = "node-test"
	cfg.Node.MasterInsecureTLS = true
	csr, key, err := GenerateAgentCSR("agent")
	if err != nil {
		t.Fatal(err)
	}
	cert, _, err := SignAgentCSR(csr, cfg.Node.ID, caCert, caKey)
	if err != nil {
		t.Fatal(err)
	}
	if err := os.MkdirAll(cfg.TLSDir(), 0o750); err != nil {
		t.Fatal(err)
	}
	for path, contents := range map[string][]byte{
		cfg.AgentCertPath():         cert,
		cfg.AgentKeyPath():          key,
		cfg.MasterIdentityPubPath(): []byte(base64.StdEncoding.EncodeToString(masterPub)),
	} {
		if err := os.WriteFile(path, contents, 0o600); err != nil {
			t.Fatal(err)
		}
	}

	otherFP := CertDERFingerprintHex([]byte("previous master cert"))
	for _, tc := range []struct {
		name       string
		challenge  string
		pin        string
		trustCA    bool
		wantTunnel bool
	}{
		{name: "rotated certificate", challenge: "valid", pin: otherFP, wantTunnel: true},
		{name: "legacy insecure migration", challenge: "valid", wantTunnel: true},
		{name: "mismatched fingerprint", challenge: "mismatched"},
		{name: "proxy with matching configured pin", challenge: "mismatched", pin: "current", wantTunnel: true},
		{name: "legacy master with matching pin", pin: "current", wantTunnel: true},
		{name: "legacy master with mismatched pin", pin: otherFP},
		{name: "proxy blocks POST with matching pin", challenge: "forbidden", pin: "current", wantTunnel: true},
		{name: "proxy blocks POST without a trusted leaf", challenge: "forbidden"},
		{name: "invalid JSON proof with matching pin", challenge: "invalid", pin: "current"},
		{name: "no legacy insecure fallback"},
		{name: "proxy blocks POST with a trusted CA", challenge: "forbidden", trustCA: true, wantTunnel: true},
		{name: "configured pin remains mandatory even with a trusted CA", pin: otherFP, trustCA: true},
		{name: "signed backend leaf with a trusted proxy CA", challenge: "mismatched", trustCA: true, wantTunnel: true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			var challenged, tunnelRequest atomic.Bool
			var fingerprint atomic.Pointer[string]
			master := httptest.NewUnstartedServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				nodeID := r.Header.Get(HeaderTunnelNodeID)
				certB64 := r.Header.Get(HeaderTunnelCertB64)
				proof := r.Header.Get(HeaderTunnelProof)
				if r.URL.Path == MasterChallengePath {
					challenged.Store(true)
					if len(r.TLS.PeerCertificates) != 0 {
						t.Error("challenge offered its agent TLS certificate")
					}
					if _, err := VerifyMasterChallengeRequest(nodeID, certB64, proof, caPEM, time.Now()); err != nil {
						t.Error(err)
					}
					if _, err := VerifyTunnelHandshake(nodeID, certB64, proof, caPEM, time.Now()); err == nil {
						t.Error("accepted challenge proof as tunnel authentication")
					}
					if tc.challenge == "" {
						w.WriteHeader(http.StatusNotFound)
						return
					}
					if tc.challenge == "forbidden" {
						w.WriteHeader(http.StatusForbidden)
						return
					}
					w.Header().Set("Content-Type", "application/json")
					if tc.challenge == "invalid" {
						_, _ = w.Write([]byte("{}"))
						return
					}
					fp := *fingerprint.Load()
					if tc.challenge == "mismatched" {
						fp = otherFP
					}
					sig := ed25519.Sign(masterKey, MasterChallengeMessage(nodeID, proof, fp))
					_ = json.NewEncoder(w).Encode(MasterChallengeResponse{
						Fingerprint: fp, Signature: base64.RawURLEncoding.EncodeToString(sig),
					})
					return
				}
				tunnelRequest.Store(true)
				if _, err := VerifyTunnelHandshake(nodeID, certB64, proof, caPEM, time.Now()); err != nil {
					t.Error(err)
				}
				w.WriteHeader(http.StatusBadRequest)
			}))
			master.TLS = &tls.Config{ClientAuth: tls.RequestClientCert}
			master.StartTLS()
			defer master.Close()
			currentFP := CertDERFingerprintHex(master.Certificate().Raw)
			fingerprint.Store(&currentFP)

			next := *cfg
			next.Node.MasterURL = master.URL
			next.Node.MasterCertFingerprint = tc.pin
			if tc.pin == "current" {
				next.Node.MasterCertFingerprint = currentFP
			}
			if tc.trustCA {
				ca := pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: master.Certificate().Raw})
				if err := os.WriteFile(next.MasterCACertPath(), ca, 0o600); err != nil {
					t.Fatal(err)
				}
				t.Cleanup(func() { _ = os.Remove(next.MasterCACertPath()) })
			}
			if err := connectAndServeAgentOnce(t.Context(), &next, nil, nil, nil, time.Now); err == nil {
				t.Fatal("expected test server to decline upgrading to WebSocket")
			}
			if !challenged.Load() || tunnelRequest.Load() != tc.wantTunnel {
				t.Fatalf("challenged=%t tunnel request=%t, want tunnel request=%t", challenged.Load(), tunnelRequest.Load(), tc.wantTunnel)
			}
		})
	}
}
