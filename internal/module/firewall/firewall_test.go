package firewall

import (
	"bytes"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"path/filepath"
	"testing"

	"github.com/NotPeppa/ZeroPanel/internal/config"
	"github.com/NotPeppa/ZeroPanel/internal/store"
	"github.com/NotPeppa/ZeroPanel/internal/system/platform"
)

func TestFirewallDualProtoRuleAndLockoutProtection(t *testing.T) {
	tmp := t.TempDir()
	st, err := store.Open(filepath.Join(tmp, "panel.db"))
	if err != nil {
		t.Fatalf("open store: %v", err)
	}
	defer st.Close()

	cfg, err := config.Default()
	if err != nil {
		t.Fatalf("default cfg: %v", err)
	}
	cfg.Server.Port = 19800

	mod := New(platform.Detect(nil), cfg, st)
	mux := http.NewServeMux()
	mod.Register(mux)

	doReq := func(method, path string, payload any) *httptest.ResponseRecorder {
		var body bytes.Buffer
		if payload != nil {
			_ = json.NewEncoder(&body).Encode(payload)
		}
		req := httptest.NewRequest(method, path, &body)
		rec := httptest.NewRecorder()
		mux.ServeHTTP(rec, req)
		return rec
	}

	// 1. Add dual-protocol (TCP/UDP) allow rule for 443 (HTTP/3 + HTTPS)
	addRec := doReq("POST", "/api/v1/nodes/local/firewall/rules", map[string]any{
		"rule_type":  "port",
		"action":     "allow",
		"proto":      "tcp+udp",
		"port_range": "443",
		"remark":     "HTTPS + HTTP/3 QUIC",
	})
	if addRec.Code != http.StatusCreated {
		t.Fatalf("expected 201 for tcp+udp rule, got %d: %s", addRec.Code, addRec.Body.String())
	}

	// 2. Verify GET returns tcp+udp rule + candidates + ssh_ports
	getRec := doReq("GET", "/api/v1/nodes/local/firewall", nil)
	if getRec.Code != http.StatusOK {
		t.Fatalf("expected 200 on GET firewall, got %d", getRec.Code)
	}
	var state struct {
		PanelPort  int                  `json:"panel_port"`
		SSHPorts   []int                `json:"ssh_ports"`
		Candidates []map[string]any     `json:"candidates"`
		Rules      []store.FirewallRule `json:"rules"`
	}
	if err := json.Unmarshal(getRec.Body.Bytes(), &state); err != nil {
		t.Fatalf("decode state: %v", err)
	}
	if len(state.Rules) != 1 || state.Rules[0].Proto != "tcp+udp" || state.Rules[0].PortRange != "443" {
		t.Fatalf("unexpected rules: %+v", state.Rules)
	}
	if len(state.Candidates) != 4 || len(state.SSHPorts) == 0 {
		t.Fatalf("expected 4 candidates and non-empty ssh_ports, got %+v", state)
	}

	// 3. Self-lockout guard MUST block dropping panel port even when proto is tcp+udp!
	dropPanel := doReq("POST", "/api/v1/nodes/local/firewall/rules", map[string]any{
		"rule_type":  "port",
		"action":     "drop",
		"proto":      "tcp+udp",
		"port_range": "19700-19900",
	})
	if dropPanel.Code != http.StatusBadRequest {
		t.Fatalf("expected 400 SELF_LOCKOUT_PREVENTED when dropping panel port via tcp+udp, got %d: %s", dropPanel.Code, dropPanel.Body.String())
	}

	// 4. Self-lockout guard MUST block global drop of detected SSH port!
	sshPort := state.SSHPorts[0]
	dropSSH := doReq("POST", "/api/v1/nodes/local/firewall/rules", map[string]any{
		"rule_type":  "port",
		"action":     "drop",
		"proto":      "tcp+udp",
		"port_range": "1-65535",
	})
	if dropSSH.Code != http.StatusBadRequest {
		t.Fatalf("expected 400 SELF_LOCKOUT_PREVENTED when globally dropping SSH port %d, got %d: %s", sshPort, dropSSH.Code, dropSSH.Body.String())
	}
}
