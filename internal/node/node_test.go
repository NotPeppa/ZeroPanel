package node

import (
	"crypto/ed25519"
	"crypto/rand"
	"errors"
	"net/http"
	"path/filepath"
	"testing"
	"time"

	"github.com/NotPeppa/ZeroPanel/internal/ipc"
)

func TestClusterCASignCSRAndTunnelHandshakeAuth(t *testing.T) {
	tmp := t.TempDir()
	caCert, caKey, caCertPEM, err := EnsureClusterCA(
		filepath.Join(tmp, "cluster_ca.crt"),
		filepath.Join(tmp, "cluster_ca.key"),
	)
	if err != nil {
		t.Fatalf("EnsureClusterCA failed: %v", err)
	}

	csrPEM, agentKeyPEM, err := GenerateAgentCSR("edge-hk-01")
	if err != nil {
		t.Fatalf("GenerateAgentCSR failed: %v", err)
	}

	nodeID := "node-hk01a2b3"
	agentCertPEM, serialHex, err := SignAgentCSR(csrPEM, nodeID, caCert, caKey)
	if err != nil || serialHex == "" {
		t.Fatalf("SignAgentCSR failed: err=%v serial=%q", err, serialHex)
	}

	hdrs, err := BuildTunnelHandshakeHeaders(nodeID, "0.1.0", agentCertPEM, agentKeyPEM)
	if err != nil {
		t.Fatalf("BuildTunnelHandshakeHeaders failed: %v", err)
	}

	gotSerial, err := VerifyTunnelHandshake(
		hdrs[HeaderTunnelNodeID],
		hdrs[HeaderTunnelCertB64],
		hdrs[HeaderTunnelProof],
		caCertPEM,
		time.Now(),
	)
	if err != nil {
		t.Fatalf("VerifyTunnelHandshake valid failed: %v", err)
	}
	if gotSerial != serialHex {
		t.Fatalf("serial = %q, want %q", gotSerial, serialHex)
	}

	// 1. NodeID spoofing must fail CN match
	if _, err := VerifyTunnelHandshake("node-other", hdrs[HeaderTunnelCertB64], hdrs[HeaderTunnelProof], caCertPEM, time.Now()); err == nil {
		t.Fatal("expected CN mismatch failure when spoofing nodeID")
	}

	// 2. Expired timestamp (>60s skew) must fail
	if _, err := VerifyTunnelHandshake(nodeID, hdrs[HeaderTunnelCertB64], hdrs[HeaderTunnelProof], caCertPEM, time.Now().Add(5*time.Minute)); err == nil {
		t.Fatal("expected expired proof timestamp to be rejected")
	}

	// 3. Certificate signed by untrusted CA must fail
	otherTmp := t.TempDir()
	_, _, untrustedCAPEM, _ := EnsureClusterCA(filepath.Join(otherTmp, "ca.crt"), filepath.Join(otherTmp, "ca.key"))
	if _, err := VerifyTunnelHandshake(nodeID, hdrs[HeaderTunnelCertB64], hdrs[HeaderTunnelProof], untrustedCAPEM, time.Now()); err == nil {
		t.Fatal("expected certificate signed by untrusted CA to be rejected")
	}
}

func TestCrossNodeIdentityTokenVerificationAndScopeIsolation(t *testing.T) {
	_, masterPriv, _ := ed25519.GenerateKey(rand.Reader)
	_, agentLocalPriv, _ := ed25519.GenerateKey(rand.Reader)

	masterIssuer := ipc.NewTokenIssuer(masterPriv)
	agentVerifier := ipc.NewTokenVerifier(agentLocalPriv.Public().(ed25519.PublicKey), "local")
	agentVerifier.SetMasterTrust(masterIssuer.PublicKey(), "node-88aa99bb")

	now := time.Now()
	tok, err := masterIssuer.Issue(ipc.IdentityClaims{
		RequestID:  "req-1001",
		NodeID:     "node-88aa99bb",
		UserID:     1,
		Username:   "admin",
		SessionID:  "sess-1",
		Reverified: true,
		Method:     "POST",
		Path:       "/api/v1/nodes/node-88aa99bb/sites",
		ClientIP:   "203.0.113.9",
	}, now)
	if err != nil {
		t.Fatal(err)
	}

	// Agent Gateway rewrites /api/v1/nodes/node-88aa99bb/sites -> /api/v1/nodes/local/sites (§15.3 Step 4)
	claims, err := agentVerifier.Verify(tok, "POST", "/api/v1/nodes/local/sites", now)
	if err != nil {
		t.Fatalf("expected rewritten path token verified on target agent, got %v", err)
	}
	if !claims.Reverified || claims.Username != "admin" {
		t.Fatalf("unexpected verified claims: %+v", claims)
	}

	// Token issued for node-other MUST be rejected on node-88aa99bb!
	otherTok, _ := masterIssuer.Issue(ipc.IdentityClaims{
		RequestID: "req-1002",
		NodeID:    "node-other999",
		UserID:    1,
		Username:  "admin",
		Method:    "GET",
		Path:      "/api/v1/nodes/node-other999/overview",
	}, now)
	if _, err := agentVerifier.Verify(otherTok, "GET", "/api/v1/nodes/local/overview", now); !errors.Is(err, ipc.ErrScopeMismatch) {
		t.Fatalf("expected ErrScopeMismatch for wrong target node token, got %v", err)
	}
}

func TestClockOffsetAutoCalibrationForDriftedAgents(t *testing.T) {
	tmp := t.TempDir()
	caCert, caKey, caCertPEM, err := EnsureClusterCA(
		filepath.Join(tmp, "cluster_ca.crt"),
		filepath.Join(tmp, "cluster_ca.key"),
	)
	if err != nil {
		t.Fatalf("EnsureClusterCA failed: %v", err)
	}

	csrPEM, agentKeyPEM, err := GenerateAgentCSR("oracle-arm64")
	if err != nil {
		t.Fatalf("GenerateAgentCSR failed: %v", err)
	}
	nodeID := "node-4xuftuhu"
	agentCertPEM, _, err := SignAgentCSR(csrPEM, nodeID, caCert, caKey)
	if err != nil {
		t.Fatalf("SignAgentCSR failed: %v", err)
	}

	for _, skew := range []time.Duration{-184 * time.Second, 2 * time.Hour} {
		masterNow := time.Now().UTC().Truncate(time.Second)
		driftedAgentNow := masterNow.Add(skew)

		// 1. Uncalibrated proof signed with driftedAgentNow fails Master's ±60s replay window
		badHdrs, err := BuildTunnelHandshakeHeadersAt(nodeID, "0.1.4", agentCertPEM, agentKeyPEM, driftedAgentNow)
		if err != nil {
			t.Fatal(err)
		}
		if _, err := VerifyTunnelHandshake(nodeID, badHdrs[HeaderTunnelCertB64], badHdrs[HeaderTunnelProof], caCertPEM, masterNow); err == nil {
			t.Fatalf("expected uncalibrated %v skew proof to fail verification", skew)
		}

		// 2. Agent parses Master's standard HTTP Date header from the rejected handshake response
		dateHdr := masterNow.Format(http.TimeFormat)
		offsetSec, ok := parseServerClockOffsetSec(dateHdr, driftedAgentNow, driftedAgentNow.Add(40*time.Millisecond))
		if !ok {
			t.Fatalf("expected HTTP Date %q to parse cleanly", dateHdr)
		}

		// 3. Re-signing with calibrated offset passes Master's strict ±60s verification immediately
		calibratedAt := driftedAgentNow.Add(time.Duration(offsetSec) * time.Second)
		goodHdrs, err := BuildTunnelHandshakeHeadersAt(nodeID, "0.1.4", agentCertPEM, agentKeyPEM, calibratedAt)
		if err != nil {
			t.Fatal(err)
		}
		if _, err := VerifyTunnelHandshake(nodeID, goodHdrs[HeaderTunnelCertB64], goodHdrs[HeaderTunnelProof], caCertPEM, masterNow); err != nil {
			t.Fatalf("expected calibrated proof for skew=%v (offsetSec=%d) to pass, got: %v", skew, offsetSec, err)
		}
	}
}
