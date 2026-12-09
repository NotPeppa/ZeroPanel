package mcp

import (
	"bytes"
	"context"
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

type auditEvent struct {
	actor  string
	action string
	target string
	result string
}

type roundTripFunc func(req *http.Request) (*http.Response, error)

func (f roundTripFunc) RoundTrip(req *http.Request) (*http.Response, error) {
	return f(req)
}

func TestMCPProtocolAndScopeGuardrails(t *testing.T) {
	var allowWrite bool
	var dispatchedPaths []string
	var audits []auditEvent

	srv := NewServer(
		func(_ context.Context, _ *http.Request, nodeID, method, apiPath string, _ url.Values, _ any) (int, []byte, error) {
			dispatchedPaths = append(dispatchedPaths, method+" "+nodeID+" "+apiPath)
			return http.StatusOK, []byte(`{"status":"ok","node_id":"` + nodeID + `"}`), nil
		},
		func(_ context.Context, actor, _, action, target, result, _ string) {
			audits = append(audits, auditEvent{actor: actor, action: action, target: target, result: result})
		},
		func(_ *http.Request) (CallerInfo, error) {
			return CallerInfo{
				Username:   "admin",
				KeyName:    "claude-code",
				ClientIP:   "10.0.0.8",
				AllowWrite: allowWrite,
			}, nil
		},
	)

	// 1. GET returns 405 Method Not Allowed per MCP Streamable HTTP 2025-03-26 §2.1
	{
		rec := httptest.NewRecorder()
		srv.ServeHTTP(rec, httptest.NewRequest(http.MethodGet, "/api/v1/mcp", nil))
		if rec.Code != http.StatusMethodNotAllowed {
			t.Fatalf("expected 405 for GET /api/v1/mcp, got %d", rec.Code)
		}
	}

	// 2. Notification returns 202 Accepted with empty body
	{
		rec := httptest.NewRecorder()
		req := httptest.NewRequest(http.MethodPost, "/api/v1/mcp", strings.NewReader(`{"jsonrpc":"2.0","method":"notifications/initialized"}`))
		srv.ServeHTTP(rec, req)
		if rec.Code != http.StatusAccepted || strings.TrimSpace(rec.Body.String()) != "" {
			t.Fatalf("expected 202 empty body for notification, got %d %q", rec.Code, rec.Body.String())
		}
	}

	// 3. initialize negotiates protocol version
	{
		rec := httptest.NewRecorder()
		req := httptest.NewRequest(http.MethodPost, "/api/v1/mcp", strings.NewReader(`{"jsonrpc":"2.0","id":1,"method":"initialize","params":{"protocolVersion":"2024-11-05"}}`))
		srv.ServeHTTP(rec, req)
		if rec.Code != http.StatusOK {
			t.Fatalf("initialize status=%d", rec.Code)
		}
		var out struct {
			Result struct {
				ProtocolVersion string `json:"protocolVersion"`
				Instructions    string `json:"instructions"`
			} `json:"result"`
		}
		if err := json.Unmarshal(rec.Body.Bytes(), &out); err != nil {
			t.Fatalf("decode initialize: %v", err)
		}
		if out.Result.ProtocolVersion != "2024-11-05" {
			t.Fatalf("expected negotiated protocolVersion 2024-11-05, got %q", out.Result.ProtocolVersion)
		}
		if !strings.Contains(out.Result.Instructions, "mcp:read") {
			t.Fatalf("expected read-only instruction hint, got %q", out.Result.Instructions)
		}
	}

	// 4. tools/list in mcp:read vs mcp:ops
	allowWrite = false
	readOnlyCount := countListedTools(t, srv)
	if readOnlyCount != 17 {
		t.Fatalf("expected 17 read-only tools for mcp:read, got %d", readOnlyCount)
	}

	allowWrite = true
	opsCount := countListedTools(t, srv)
	if opsCount != 24 {
		t.Fatalf("expected 24 total tools for mcp:ops, got %d", opsCount)
	}

	// 5. Direct write tool call under mcp:read is blocked and audited as "denied"
	allowWrite = false
	{
		isErr, text := callTool(t, srv, "manage_service", map[string]any{"service": "nginx", "action": "restart"})
		if !isErr || !strings.Contains(text, "Permission denied") {
			t.Fatalf("expected write tool blocked in mcp:read mode, got isErr=%v text=%q", isErr, text)
		}
		if len(audits) == 0 || audits[len(audits)-1].result != "denied" || audits[len(audits)-1].actor != "admin(mcp:claude-code)" {
			t.Fatalf("expected denied audit entry, got %+v", audits)
		}
	}

	// 6. Sensitive credential files blocked even when AllowWrite=true
	allowWrite = true
	for _, blockedPath := range []string{
		"/var/lib/zeropanel/secret.key",
		"/etc/zeropanel/config.toml",
		"/etc/shadow",
		"/root/.ssh/id_ed25519",
		"/proc/self/root/etc/shadow",
		"/proc/1/environ",
		"/sys/kernel/notes",
		"/dev/zero",
		"/srv/app/.env",
	} {
		before := len(dispatchedPaths)
		isErr, text := callTool(t, srv, "read_text_file", map[string]any{"path": blockedPath})
		if !isErr || !strings.Contains(strings.ToLower(text), "access denied") {
			t.Fatalf("expected sensitive path %s blocked, got isErr=%v text=%q", blockedPath, isErr, text)
		}
		if len(dispatchedPaths) != before {
			t.Fatalf("sensitive path %s must not dispatch backend request", blockedPath)
		}
	}
	// Symlink pointing to sensitive secret.key must also be blocked after EvalSymlinks
	tmp := t.TempDir()
	secretFile := filepath.Join(tmp, "secret.key")
	_ = os.WriteFile(secretFile, []byte("top-secret"), 0o600)
	symPath := filepath.Join(tmp, "innocent.log")
	if err := os.Symlink(secretFile, symPath); err == nil {
		if !IsSensitivePathBlockedForMCP(symPath) {
			t.Fatalf("expected symlink to secret.key (%s) to be blocked for MCP", symPath)
		}
	}

	// 7. Stopping sshd or zeropanel is hard-blocked even in mcp:ops
	for _, criticalSvc := range []string{"sshd", "zeropanel"} {
		isErr, _ := callTool(t, srv, "manage_service", map[string]any{"service": criticalSvc, "action": "stop"})
		if !isErr {
			t.Fatalf("expected stopping %s to be hard-blocked", criticalSvc)
		}
	}

	// 8. Multi-node inspection dispatches target node_id transparently
	{
		isErr, text := callTool(t, srv, "get_node_overview", map[string]any{"node_id": "agent-hk-01"})
		if isErr || !strings.Contains(text, "agent-hk-01") {
			t.Fatalf("expected remote node overview success, got isErr=%v text=%q", isErr, text)
		}
	}
}

func TestRunStdioBridgeFramingAndAuth(t *testing.T) {
	var seenAuth string
	srv := NewServer(
		func(_ context.Context, _ *http.Request, _, _, _ string, _ url.Values, _ any) (int, []byte, error) {
			return http.StatusOK, []byte(`{"items":[{"id":"local","online":true}]}`), nil
		},
		nil,
		func(r *http.Request) (CallerInfo, error) {
			seenAuth = r.Header.Get("Authorization")
			return CallerInfo{Username: "admin", KeyName: "cursor", AllowWrite: false}, nil
		},
	)

	mockClient := &http.Client{
		Transport: roundTripFunc(func(req *http.Request) (*http.Response, error) {
			rec := httptest.NewRecorder()
			srv.ServeHTTP(rec, req)
			res := rec.Result()
			res.Body = io.NopCloser(bytes.NewReader(rec.Body.Bytes()))
			return res, nil
		}),
	}

	stdinData := strings.Join([]string{
		`{"jsonrpc":"2.0","id":1,"method":"initialize","params":{"protocolVersion":"2025-03-26"}}`,
		`{"jsonrpc":"2.0","method":"notifications/initialized"}`,
		`{"jsonrpc":"2.0","id":2,"method":"tools/call","params":{"name":"list_nodes","arguments":{}}}`,
	}, "\n") + "\n"

	var stdout bytes.Buffer
	err := RunStdioBridge(context.Background(), StdioOptions{
		ServerURL:  "https://127.0.0.1:9800/a8f3k2x9",
		APIKey:     "zp_live_unit_test_key",
		HTTPClient: mockClient,
	}, strings.NewReader(stdinData), &stdout)
	if err != nil {
		t.Fatalf("RunStdioBridge error: %v", err)
	}

	if seenAuth != "Bearer zp_live_unit_test_key" {
		t.Fatalf("expected Authorization header forwarded, got %q", seenAuth)
	}

	lines := strings.Split(strings.TrimSpace(stdout.String()), "\n")
	if len(lines) != 2 {
		t.Fatalf("expected 2 stdout JSON-RPC lines (notification skipped), got %d:\n%s", len(lines), stdout.String())
	}
	if !strings.Contains(lines[0], `"protocolVersion":"2025-03-26"`) {
		t.Fatalf("unexpected line 1: %s", lines[0])
	}
	if !strings.Contains(lines[1], `"id":2`) || !strings.Contains(lines[1], `"isError":false`) {
		t.Fatalf("unexpected line 2: %s", lines[1])
	}
}

func countListedTools(t *testing.T, srv *Server) int {
	t.Helper()
	rec := httptest.NewRecorder()
	req := httptest.NewRequest(http.MethodPost, "/api/v1/mcp", strings.NewReader(`{"jsonrpc":"2.0","id":10,"method":"tools/list"}`))
	srv.ServeHTTP(rec, req)
	var out struct {
		Result struct {
			Tools []map[string]any `json:"tools"`
		} `json:"result"`
	}
	if err := json.Unmarshal(rec.Body.Bytes(), &out); err != nil {
		t.Fatalf("decode tools/list: %v", err)
	}
	return len(out.Result.Tools)
}

func callTool(t *testing.T, srv *Server, name string, args map[string]any) (bool, string) {
	t.Helper()
	payload, _ := json.Marshal(map[string]any{
		"jsonrpc": "2.0",
		"id":      99,
		"method":  "tools/call",
		"params": map[string]any{
			"name":      name,
			"arguments": args,
		},
	})
	rec := httptest.NewRecorder()
	req := httptest.NewRequest(http.MethodPost, "/api/v1/mcp", bytes.NewReader(payload))
	srv.ServeHTTP(rec, req)
	var out struct {
		Result struct {
			IsError bool `json:"isError"`
			Content []struct {
				Text string `json:"text"`
			} `json:"content"`
		} `json:"result"`
	}
	if err := json.Unmarshal(rec.Body.Bytes(), &out); err != nil {
		t.Fatalf("decode tools/call %s: %v (raw=%s)", name, err, rec.Body.String())
	}
	var txt string
	if len(out.Result.Content) > 0 {
		txt = out.Result.Content[0].Text
	}
	return out.Result.IsError, txt
}
