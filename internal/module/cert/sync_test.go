package cert

import (
	"bytes"
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"sync/atomic"
	"testing"
	"time"

	"github.com/NotPeppa/ZeroPanel/internal/config"
	"github.com/NotPeppa/ZeroPanel/internal/store"
)

func TestMasterToAgentCertSyncManualAndAutoOnUpdate(t *testing.T) {
	ctx := context.Background()

	// Setup Master node
	masterDir := t.TempDir()
	masterStore, err := store.Open(filepath.Join(masterDir, "panel.db"))
	if err != nil {
		t.Fatalf("open master store: %v", err)
	}
	defer masterStore.Close()
	masterCfg, err := config.Default()
	if err != nil {
		t.Fatalf("master config: %v", err)
	}
	masterCfg.Paths.DataDir = masterDir
	masterCfg.Node.Role = "master"

	var masterReloads atomic.Int32
	masterMod := New(masterCfg, masterStore, nil, nil, func() error {
		masterReloads.Add(1)
		return nil
	})
	masterMux := http.NewServeMux()
	masterMod.Register(masterMux)

	// Setup Agent node
	agentDir := t.TempDir()
	agentStore, err := store.Open(filepath.Join(agentDir, "panel.db"))
	if err != nil {
		t.Fatalf("open agent store: %v", err)
	}
	defer agentStore.Close()
	agentCfg, err := config.Default()
	if err != nil {
		t.Fatalf("agent config: %v", err)
	}
	agentCfg.Paths.DataDir = agentDir
	agentCfg.Node.Role = "agent"

	var agentReloads atomic.Int32
	agentMod := New(agentCfg, agentStore, nil, nil, func() error {
		agentReloads.Add(1)
		return nil
	})
	agentMux := http.NewServeMux()
	agentMod.Register(agentMux)

	// Wire Master -> Agent remote dispatch in-memory
	masterMod.SetRemoteDispatch(func(ctx context.Context, _ *http.Request, nodeID, method, apiPath string, body any) (int, []byte, error) {
		if nodeID != "agent-1" {
			return http.StatusBadGateway, []byte(`{"error":{"code":"NODE_OFFLINE","message":"远程节点不在线"}}`), nil
		}
		raw, _ := json.Marshal(body)
		req := httptest.NewRequest(method, apiPath, bytes.NewReader(raw)).WithContext(ctx)
		req.Header.Set("Content-Type", "application/json")
		rec := httptest.NewRecorder()
		agentMux.ServeHTTP(rec, req)
		return rec.Code, rec.Body.Bytes(), nil
	})

	// 1. Import a user-managed custom PEM certificate on Master
	now := time.Now().UTC().Truncate(time.Second)
	pemV1, keyV1 := makeLeafPEM(t, []string{"*.example.com", "example.com"}, "CustomCA-v1", now.Add(-24*time.Hour), now.Add(30*24*time.Hour))
	importBody, _ := json.Marshal(map[string]string{
		"name":     "泛域名主证书",
		"cert_pem": string(pemV1),
		"key_pem":  string(keyV1),
	})
	importRec := httptest.NewRecorder()
	masterMux.ServeHTTP(importRec, httptest.NewRequest(http.MethodPost, "/api/v1/nodes/local/certs/import", bytes.NewReader(importBody)))
	if importRec.Code != http.StatusCreated {
		t.Fatalf("import cert failed: %d %s", importRec.Code, importRec.Body.String())
	}
	var imported struct {
		Item store.Certificate `json:"item"`
	}
	if err := json.Unmarshal(importRec.Body.Bytes(), &imported); err != nil {
		t.Fatalf("decode import: %v", err)
	}
	masterCertID := imported.Item.ID

	// 2. Manually sync to both online agent-1 and offline agent-2
	syncReqBody, _ := json.Marshal(map[string]any{
		"node_ids":     []string{"agent-1", "agent-2"},
		"save_targets": true,
		"auto_sync":    true,
	})
	syncRec := httptest.NewRecorder()
	masterMux.ServeHTTP(syncRec, httptest.NewRequest(http.MethodPost, "/api/v1/nodes/local/certs/1/sync", bytes.NewReader(syncReqBody)))
	if syncRec.Code != http.StatusOK {
		t.Fatalf("manual sync failed: %d %s", syncRec.Code, syncRec.Body.String())
	}
	var syncResp struct {
		Succeeded int              `json:"succeeded"`
		Failed    int              `json:"failed"`
		Results   []CertSyncResult `json:"results"`
	}
	if err := json.Unmarshal(syncRec.Body.Bytes(), &syncResp); err != nil {
		t.Fatalf("decode sync resp: %v", err)
	}
	if syncResp.Succeeded != 1 || syncResp.Failed != 1 {
		t.Fatalf("expected succeeded=1 failed=1, got %+v", syncResp)
	}

	// Verify agent-1 received certificate with source="synced" and reloaded
	agentCerts, err := agentStore.ListCertificates(ctx)
	if err != nil || len(agentCerts) != 1 {
		t.Fatalf("expected 1 synced cert on agent-1, got %d err=%v", len(agentCerts), err)
	}
	agentCertID := agentCerts[0].ID
	if agentCerts[0].Source != "synced" || agentCerts[0].Issuer != "CustomCA-v1" {
		t.Fatalf("unexpected agent cert: %+v", agentCerts[0])
	}
	if agentReloads.Load() != 1 {
		t.Fatalf("expected agent reload count 1, got %d", agentReloads.Load())
	}

	// 3. Update custom certificate content on Master -> should reload Master AND auto-sync to agent-1 in-place (keeping same agent cert_id!)
	pemV2, keyV2 := makeLeafPEM(t, []string{"*.example.com", "example.com"}, "CustomCA-v2", now, now.Add(90*24*time.Hour))
	updateBody, _ := json.Marshal(map[string]any{
		"name":     "泛域名主证书-2026",
		"cert_pem": string(pemV2),
		"key_pem":  string(keyV2),
	})
	updRec := httptest.NewRecorder()
	masterMux.ServeHTTP(updRec, httptest.NewRequest(http.MethodPut, "/api/v1/nodes/local/certs/1/content", bytes.NewReader(updateBody)))
	if updRec.Code != http.StatusOK {
		t.Fatalf("update cert content failed: %d %s", updRec.Code, updRec.Body.String())
	}
	if masterReloads.Load() != 1 {
		t.Fatalf("expected master reload count 1, got %d", masterReloads.Load())
	}

	agentCertsAfter, err := agentStore.ListCertificates(ctx)
	if err != nil || len(agentCertsAfter) != 1 {
		t.Fatalf("expected still 1 cert on agent-1 after update, got %d err=%v", len(agentCertsAfter), err)
	}
	if agentCertsAfter[0].ID != agentCertID {
		t.Fatalf("expected agent cert ID to stay %d, got %d", agentCertID, agentCertsAfter[0].ID)
	}
	if agentCertsAfter[0].Issuer != "CustomCA-v2" || agentCertsAfter[0].Name != "泛域名主证书-2026" {
		t.Fatalf("expected updated agent cert metadata, got %+v", agentCertsAfter[0])
	}
	if agentReloads.Load() != 2 {
		t.Fatalf("expected agent reload count 2 after auto-sync, got %d", agentReloads.Load())
	}
	diskCert, err := os.ReadFile(agentCertsAfter[0].CertPath)
	if err != nil || !bytes.Equal(bytes.TrimSpace(diskCert), bytes.TrimSpace(pemV2)) {
		t.Fatalf("expected agent disk cert to match pemV2, err=%v", err)
	}

	// 4. AutoSyncCertificate (used by ACME renew & CLI cert-renew) pushes to auto_sync=true targets
	autoResults, err := masterMod.AutoSyncCertificate(ctx, masterCertID)
	if err != nil {
		t.Fatalf("AutoSyncCertificate: %v", err)
	}
	if len(autoResults) != 2 || agentReloads.Load() != 3 {
		t.Fatalf("expected 2 auto-sync results and agent reload 3, got results=%+v reloads=%d", autoResults, agentReloads.Load())
	}
}
