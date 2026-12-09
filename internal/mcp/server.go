package mcp

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"path/filepath"
	"regexp"
	"strconv"
	"strings"

	"github.com/NotPeppa/ZeroPanel/internal/version"
)

const (
	DefaultProtocolVersion = "2025-03-26"
	ScopeMCPRead           = "mcp:read"
	ScopeMCPOps            = "mcp:ops"
	ScopeFullAdmin         = "*"
)

var validNodeIDRe = regexp.MustCompile(`^[a-zA-Z0-9._-]{1,64}$`)

// CallerInfo describes the authenticated identity and effective MCP capability level.
type CallerInfo struct {
	Username   string
	KeyName    string // non-empty when authenticated via API Key
	ClientIP   string
	AllowWrite bool // true for ["*"] or ["mcp:ops"], false for ["mcp:read"]
}

func (c CallerInfo) AuditActor() string {
	if c.KeyName != "" {
		return fmt.Sprintf("%s(mcp:%s)", c.Username, c.KeyName)
	}
	return fmt.Sprintf("%s(mcp)", c.Username)
}

// ParseScopes extracts scope tokens from the JSON array stored in api_keys.scopes.
func ParseScopes(rawJSON string) []string {
	var arr []string
	if err := json.Unmarshal([]byte(strings.TrimSpace(rawJSON)), &arr); err == nil && len(arr) > 0 {
		return arr
	}
	return []string{ScopeFullAdmin}
}

// ScopesAllowWrite reports whether the parsed API key scopes grant write/operations tools.
func ScopesAllowWrite(scopes []string) bool {
	for _, sc := range scopes {
		switch strings.ToLower(strings.TrimSpace(sc)) {
		case ScopeFullAdmin, ScopeMCPOps, "write", "admin":
			return true
		}
	}
	return false
}

// ScopesAllowFullAdminTakeover reports whether the key has unrestricted "*" scope (allowing panel settings/password/uninstall).
func ScopesAllowFullAdminTakeover(scopes []string) bool {
	for _, sc := range scopes {
		if strings.TrimSpace(sc) == ScopeFullAdmin {
			return true
		}
	}
	return false
}

// DispatchFunc executes an internal panel REST API call against `nodeID` ("local" or enrolled Agent ID).
type DispatchFunc func(ctx context.Context, r *http.Request, nodeID, method, apiPath string, query url.Values, body any) (statusCode int, respBody []byte, err error)

// AuditFunc records MCP tool invocations into ZeroPanel's security audit log.
type AuditFunc func(ctx context.Context, actor, clientIP, action, target, result, detail string)

// ResolveCallerFunc extracts the authenticated caller & scope permissions from the HTTP request.
type ResolveCallerFunc func(r *http.Request) (CallerInfo, error)

type Server struct {
	dispatch      DispatchFunc
	audit         AuditFunc
	resolveCaller ResolveCallerFunc
	tools         []toolDef
	toolMap       map[string]toolDef
}

type toolDef struct {
	Name        string
	Description string
	ReadOnly    bool
	InputSchema map[string]any
	Exec        func(ctx context.Context, r *http.Request, caller CallerInfo, args map[string]any, dispatch DispatchFunc) (string, error)
}

func NewServer(dispatch DispatchFunc, audit AuditFunc, resolveCaller ResolveCallerFunc) *Server {
	s := &Server{
		dispatch:      dispatch,
		audit:         audit,
		resolveCaller: resolveCaller,
		toolMap:       make(map[string]toolDef),
	}
	s.registerBuiltinTools()
	return s
}

// --- JSON-RPC 2.0 Types ---

type rpcRequest struct {
	JSONRPC string          `json:"jsonrpc"`
	ID      json.RawMessage `json:"id,omitempty"`
	Method  string          `json:"method"`
	Params  json.RawMessage `json:"params,omitempty"`
}

type rpcResponse struct {
	JSONRPC string          `json:"jsonrpc"`
	ID      json.RawMessage `json:"id"`
	Result  any             `json:"result,omitempty"`
	Error   *rpcError       `json:"error,omitempty"`
}

type rpcError struct {
	Code    int    `json:"code"`
	Message string `json:"message"`
}

func (s *Server) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	// MCP Streamable HTTP (2025-03-26) endpoint semantics:
	switch r.Method {
	case http.MethodGet:
		// Per MCP 2025-03-26 §2.1: return 405 when standalone server-initiated SSE stream is not needed
		w.Header().Set("Allow", "POST, DELETE")
		w.WriteHeader(http.StatusMethodNotAllowed)
		return
	case http.MethodDelete:
		w.Header().Set("Content-Type", "application/json; charset=utf-8")
		w.WriteHeader(http.StatusOK)
		_, _ = w.Write([]byte(`{"closed":true}`))
		return
	case http.MethodPost:
	default:
		w.Header().Set("Allow", "POST, DELETE")
		w.WriteHeader(http.StatusMethodNotAllowed)
		return
	}

	caller, err := s.resolveCaller(r)
	if err != nil {
		w.Header().Set("Content-Type", "application/json; charset=utf-8")
		w.WriteHeader(http.StatusUnauthorized)
		_ = json.NewEncoder(w).Encode(map[string]any{
			"error": map[string]any{"code": "UNAUTHORIZED", "message": err.Error()},
		})
		return
	}

	rawBody, err := io.ReadAll(http.MaxBytesReader(w, r.Body, 2*1024*1024))
	if err != nil {
		writeRPCError(w, json.RawMessage("null"), -32700, "Failed to read request body")
		return
	}
	trimmed := bytes.TrimSpace(rawBody)
	if len(trimmed) == 0 {
		writeRPCError(w, json.RawMessage("null"), -32700, "Empty JSON-RPC body")
		return
	}

	// Support both single JSON-RPC message and JSON-RPC batch array
	if trimmed[0] == '[' {
		var batch []rpcRequest
		if err := json.Unmarshal(trimmed, &batch); err != nil || len(batch) == 0 {
			writeRPCError(w, json.RawMessage("null"), -32700, "Invalid JSON-RPC batch")
			return
		}
		var responses []rpcResponse
		for _, item := range batch {
			if resp, hasResp := s.handleMessage(r.Context(), r, caller, item); hasResp {
				responses = append(responses, resp)
			}
		}
		if len(responses) == 0 {
			w.WriteHeader(http.StatusAccepted)
			return
		}
		w.Header().Set("Content-Type", "application/json; charset=utf-8")
		w.WriteHeader(http.StatusOK)
		_ = json.NewEncoder(w).Encode(responses)
		return
	}

	var single rpcRequest
	if err := json.Unmarshal(trimmed, &single); err != nil {
		writeRPCError(w, json.RawMessage("null"), -32700, "Invalid JSON-RPC payload")
		return
	}
	resp, hasResp := s.handleMessage(r.Context(), r, caller, single)
	if !hasResp {
		w.WriteHeader(http.StatusAccepted)
		return
	}
	w.Header().Set("Content-Type", "application/json; charset=utf-8")
	w.WriteHeader(http.StatusOK)
	_ = json.NewEncoder(w).Encode(resp)
}

func writeRPCError(w http.ResponseWriter, id json.RawMessage, code int, msg string) {
	if len(id) == 0 {
		id = json.RawMessage("null")
	}
	w.Header().Set("Content-Type", "application/json; charset=utf-8")
	w.WriteHeader(http.StatusOK)
	_ = json.NewEncoder(w).Encode(rpcResponse{
		JSONRPC: "2.0",
		ID:      id,
		Error:   &rpcError{Code: code, Message: msg},
	})
}

func isNotification(id json.RawMessage) bool {
	t := strings.TrimSpace(string(id))
	return t == ""
}

func (s *Server) handleMessage(ctx context.Context, r *http.Request, caller CallerInfo, req rpcRequest) (rpcResponse, bool) {
	if isNotification(req.ID) || strings.HasPrefix(req.Method, "notifications/") {
		return rpcResponse{}, false
	}

	switch req.Method {
	case "initialize":
		var p struct {
			ProtocolVersion string `json:"protocolVersion"`
		}
		_ = json.Unmarshal(req.Params, &p)
		protoVer := DefaultProtocolVersion
		switch p.ProtocolVersion {
		case "2024-11-05", "2025-03-26", "2025-06-18":
			protoVer = p.ProtocolVersion
		}
		modeDesc := "READ-ONLY inspection mode (mcp:read)"
		if caller.AllowWrite {
			modeDesc = "CONTROLLED-OPS mode (mcp:ops)"
		}
		return rpcResponse{
			JSONRPC: "2.0",
			ID:      req.ID,
			Result: map[string]any{
				"protocolVersion": protoVer,
				"capabilities": map[string]any{
					"tools":     map[string]any{"listChanged": false},
					"resources": map[string]any{"listChanged": false},
				},
				"serverInfo": map[string]any{
					"name":    "zeropanel-mcp",
					"version": version.Short(),
				},
				"instructions": fmt.Sprintf(
					"ZeroPanel Linux Server Panel MCP Server (%s). Pass optional node_id (default 'local') to inspect or manage enrolled cluster nodes.",
					modeDesc,
				),
			},
		}, true

	case "ping":
		return rpcResponse{
			JSONRPC: "2.0",
			ID:      req.ID,
			Result:  map[string]any{},
		}, true

	case "resources/list":
		return rpcResponse{
			JSONRPC: "2.0",
			ID:      req.ID,
			Result: map[string]any{
				"resources": []map[string]any{
					{
						"uri":         "zeropanel://nodes/list",
						"name":        "Cluster Nodes & Live Telemetry",
						"description": "Local server and all enrolled Agent nodes with online status and CPU/Memory/Disk metrics",
						"mimeType":    "application/json",
					},
					{
						"uri":         "zeropanel://nodes/local/overview",
						"name":        "Local Host System Overview",
						"description": "Real-time CPU, load, memory, disk, network rates, kernel, and daemon health",
						"mimeType":    "application/json",
					},
					{
						"uri":         "zeropanel://nodes/local/plugins",
						"name":        "Installed Plugins Summary",
						"description": "Summary of installed Web engines, PHP, Databases, Docker, Fail2ban, and FTP",
						"mimeType":    "application/json",
					},
				},
			},
		}, true

	case "resources/read":
		var p struct {
			URI string `json:"uri"`
		}
		if err := json.Unmarshal(req.Params, &p); err != nil {
			return errResp(req.ID, -32602, "Invalid resources/read params"), true
		}
		var apiPath string
		switch p.URI {
		case "zeropanel://nodes/list":
			apiPath = "/api/v1/nodes"
		case "zeropanel://nodes/local/overview":
			apiPath = "/api/v1/nodes/local/overview"
		case "zeropanel://nodes/local/plugins":
			apiPath = "/api/v1/nodes/local/plugins/summary"
		default:
			return errResp(req.ID, -32602, "Unknown resource URI: "+p.URI), true
		}
		_, body, err := s.dispatch(ctx, r, "local", http.MethodGet, apiPath, nil, nil)
		if err != nil {
			return errResp(req.ID, -32603, err.Error()), true
		}
		return rpcResponse{
			JSONRPC: "2.0",
			ID:      req.ID,
			Result: map[string]any{
				"contents": []map[string]any{
					{
						"uri":      p.URI,
						"mimeType": "application/json",
						"text":     prettyJSON(body),
					},
				},
			},
		}, true

	case "prompts/list":
		return rpcResponse{
			JSONRPC: "2.0",
			ID:      req.ID,
			Result:  map[string]any{"prompts": []any{}},
		}, true

	case "tools/list":
		var list []map[string]any
		for _, td := range s.tools {
			if !td.ReadOnly && !caller.AllowWrite {
				continue // Do not advertise write tools to read-only MCP keys
			}
			list = append(list, map[string]any{
				"name":        td.Name,
				"description": td.Description,
				"inputSchema": td.InputSchema,
				"annotations": map[string]any{
					"readOnlyHint":    td.ReadOnly,
					"destructiveHint": false,
				},
			})
		}
		if list == nil {
			list = []map[string]any{}
		}
		return rpcResponse{
			JSONRPC: "2.0",
			ID:      req.ID,
			Result:  map[string]any{"tools": list},
		}, true

	case "tools/call":
		var p struct {
			Name      string         `json:"name"`
			Arguments map[string]any `json:"arguments"`
		}
		if err := json.Unmarshal(req.Params, &p); err != nil || strings.TrimSpace(p.Name) == "" {
			return errResp(req.ID, -32602, "Invalid tools/call parameters"), true
		}
		td, ok := s.toolMap[p.Name]
		if !ok {
			return errResp(req.ID, -32601, fmt.Sprintf("Unknown MCP tool %q", p.Name)), true
		}
		if p.Arguments == nil {
			p.Arguments = map[string]any{}
		}
		targetNode := argString(p.Arguments, "node_id", "local")

		// Enforce strict Read-Only guardrail even if an AI attempts calling a write tool directly
		if !td.ReadOnly && !caller.AllowWrite {
			if s.audit != nil {
				s.audit(ctx, caller.AuditActor(), caller.ClientIP, "mcp.tool."+td.Name, targetNode, "denied", "mcp:read scope blocked write tool")
			}
			return toolResultResp(req.ID, "Permission denied: current API Key is restricted to Read-Only inspection (mcp:read) and cannot execute write/operations tools.", true), true
		}

		outText, execErr := td.Exec(ctx, r, caller, p.Arguments, s.dispatch)
		if execErr != nil {
			if s.audit != nil {
				s.audit(ctx, caller.AuditActor(), caller.ClientIP, "mcp.tool."+td.Name, targetNode, "failed", execErr.Error())
			}
			return toolResultResp(req.ID, execErr.Error(), true), true
		}
		if s.audit != nil && !td.ReadOnly {
			s.audit(ctx, caller.AuditActor(), caller.ClientIP, "mcp.tool."+td.Name, targetNode, "success", "")
		}
		return toolResultResp(req.ID, outText, false), true

	default:
		return errResp(req.ID, -32601, fmt.Sprintf("Method %q not found", req.Method)), true
	}
}

func errResp(id json.RawMessage, code int, msg string) rpcResponse {
	return rpcResponse{
		JSONRPC: "2.0",
		ID:      id,
		Error:   &rpcError{Code: code, Message: msg},
	}
}

func toolResultResp(id json.RawMessage, text string, isErr bool) rpcResponse {
	return rpcResponse{
		JSONRPC: "2.0",
		ID:      id,
		Result: map[string]any{
			"content": []map[string]any{
				{"type": "text", "text": text},
			},
			"isError": isErr,
		},
	}
}

// --- Helpers & Security Guards ---

func resolveNodeID(args map[string]any) (string, error) {
	nid := strings.TrimSpace(argString(args, "node_id", "local"))
	if nid == "" {
		nid = "local"
	}
	if !validNodeIDRe.MatchString(nid) {
		return "", fmt.Errorf("invalid node_id %q", nid)
	}
	return nid, nil
}

func argString(args map[string]any, key, def string) string {
	if v, ok := args[key]; ok && v != nil {
		switch tv := v.(type) {
		case string:
			if strings.TrimSpace(tv) != "" {
				return strings.TrimSpace(tv)
			}
		case float64:
			return strconv.FormatInt(int64(tv), 10)
		case bool:
			return strconv.FormatBool(tv)
		}
	}
	return def
}

func argInt(args map[string]any, key string, def int) int {
	if v, ok := args[key]; ok && v != nil {
		switch tv := v.(type) {
		case float64:
			return int(tv)
		case int:
			return tv
		case string:
			if n, err := strconv.Atoi(strings.TrimSpace(tv)); err == nil {
				return n
			}
		}
	}
	return def
}

func argStringSlice(args map[string]any, key string) []string {
	v, ok := args[key]
	if !ok || v == nil {
		return nil
	}
	switch tv := v.(type) {
	case []any:
		var out []string
		for _, item := range tv {
			if s, ok := item.(string); ok && strings.TrimSpace(s) != "" {
				out = append(out, strings.TrimSpace(s))
			}
		}
		return out
	case []string:
		return tv
	case string:
		var out []string
		for _, part := range strings.Split(tv, ",") {
			if strings.TrimSpace(part) != "" {
				out = append(out, strings.TrimSpace(part))
			}
		}
		return out
	}
	return nil
}

// IsSensitivePathBlockedForMCP prevents AI Agents from reading panel master keys, SQLite DB, shadow hashes, /proc|/sys|/dev, or SSH private keys.
func IsSensitivePathBlockedForMCP(rawPath string) bool {
	trimmed := strings.TrimSpace(rawPath)
	if trimmed == "" || !filepath.IsAbs(trimmed) {
		return true
	}
	cleaned := filepath.Clean(trimmed)
	if isBlockedMCPLexicalPath(cleaned) {
		return true
	}
	// Resolve symlinks (including ancestor directories) to prevent bypass via /proc/self/root or user symlinks.
	if resolved, ok := resolvePathBestEffort(cleaned); ok && resolved != cleaned {
		if isBlockedMCPLexicalPath(resolved) {
			return true
		}
	}
	return false
}

func isBlockedMCPLexicalPath(cleaned string) bool {
	lower := strings.ToLower(filepath.ToSlash(cleaned))
	blockedExactOrPrefix := []string{
		"/proc",
		"/sys",
		"/dev",
		"/etc/shadow",
		"/etc/gshadow",
		"/etc/sudoers",
		"/etc/sudoers.d",
		"/var/lib/zeropanel",
		"/etc/zeropanel",
		"/run/zeropanel",
		"/root/.ssh",
	}
	for _, b := range blockedExactOrPrefix {
		if lower == b || strings.HasPrefix(lower, b+"/") {
			return true
		}
	}
	if strings.Contains(lower, "/.ssh/") || strings.HasSuffix(lower, "/.ssh") {
		return true
	}
	base := filepath.Base(lower)
	if base == "secret.key" || base == "identity.key" || base == "panel.db" ||
		base == "panel.db-wal" || base == "panel.db-shm" ||
		base == "id_rsa" || base == "id_ed25519" || base == "id_ecdsa" ||
		base == ".env" || strings.HasPrefix(base, ".env.") ||
		strings.HasSuffix(base, ".key") || strings.HasSuffix(base, ".pem") ||
		strings.HasSuffix(base, ".p12") || strings.HasSuffix(base, ".pfx") {
		return true
	}
	return false
}

func resolvePathBestEffort(cleaned string) (string, bool) {
	if resolved, err := filepath.EvalSymlinks(cleaned); err == nil {
		return filepath.Clean(resolved), true
	}
	cur := cleaned
	var tail []string
	for {
		parent := filepath.Dir(cur)
		if parent == cur {
			return "", false
		}
		tail = append([]string{filepath.Base(cur)}, tail...)
		cur = parent
		if resolved, err := filepath.EvalSymlinks(cur); err == nil {
			parts := append([]string{resolved}, tail...)
			return filepath.Clean(filepath.Join(parts...)), true
		}
	}
}

func prettyJSON(raw []byte) string {
	var buf bytes.Buffer
	if json.Indent(&buf, raw, "", "  ") == nil {
		return buf.String()
	}
	return string(raw)
}

func callNodeAPI(ctx context.Context, r *http.Request, dispatch DispatchFunc, nodeID, method, subPath string, q url.Values, body any) (string, error) {
	status, respBytes, err := dispatch(ctx, r, nodeID, method, subPath, q, body)
	if err != nil {
		return "", err
	}
	if status >= 400 {
		return "", fmt.Errorf("panel API %s %s returned HTTP %d: %s", method, subPath, status, strings.TrimSpace(string(respBytes)))
	}
	return prettyJSON(respBytes), nil
}

func nodeProp() map[string]any {
	return map[string]any{
		"type":        "string",
		"description": "Target server node ID ('local' for current node, or enrolled Agent ID such as 'node-xxxx' on Master)",
		"default":     "local",
	}
}

func objSchema(props map[string]any, required ...string) map[string]any {
	if props == nil {
		props = map[string]any{}
	}
	s := map[string]any{
		"type":       "object",
		"properties": props,
	}
	if len(required) > 0 {
		s["required"] = required
	}
	return s
}

func (s *Server) addTool(td toolDef) {
	s.tools = append(s.tools, td)
	s.toolMap[td.Name] = td
}

func (s *Server) registerBuiltinTools() {
	// ================= READ-ONLY INSPECTION TOOLS (17) =================

	s.addTool(toolDef{
		Name:        "list_nodes",
		Description: "List the local server and all enrolled cluster Agent nodes with online tunnel status, OS info, and live CPU/Memory/Disk telemetry.",
		ReadOnly:    true,
		InputSchema: objSchema(map[string]any{}),
		Exec: func(ctx context.Context, r *http.Request, _ CallerInfo, _ map[string]any, dispatch DispatchFunc) (string, error) {
			return callNodeAPI(ctx, r, dispatch, "local", http.MethodGet, "/api/v1/nodes", nil, nil)
		},
	})

	s.addTool(toolDef{
		Name:        "get_node_overview",
		Description: "Get real-time system overview of a node: CPU%, Load 1/5/15, Memory used/total, Disk used/total, live network RX/TX rates, uptime, kernel, and ZeroPanel daemon status.",
		ReadOnly:    true,
		InputSchema: objSchema(map[string]any{"node_id": nodeProp()}),
		Exec: func(ctx context.Context, r *http.Request, _ CallerInfo, args map[string]any, dispatch DispatchFunc) (string, error) {
			nid, err := resolveNodeID(args)
			if err != nil {
				return "", err
			}
			return callNodeAPI(ctx, r, dispatch, nid, http.MethodGet, fmt.Sprintf("/api/v1/nodes/%s/overview", nid), nil, nil)
		},
	})

	s.addTool(toolDef{
		Name:        "get_metrics_history",
		Description: "Query minute-level historical CPU, Load, Memory, Disk, and Network time-series metrics for a node.",
		ReadOnly:    true,
		InputSchema: objSchema(map[string]any{
			"node_id": nodeProp(),
			"range": map[string]any{
				"type":        "string",
				"enum":        []string{"1h", "6h", "24h", "7d", "30d"},
				"description": "Time window to query (default '1h')",
				"default":     "1h",
			},
		}),
		Exec: func(ctx context.Context, r *http.Request, _ CallerInfo, args map[string]any, dispatch DispatchFunc) (string, error) {
			nid, err := resolveNodeID(args)
			if err != nil {
				return "", err
			}
			q := url.Values{"range": []string{argString(args, "range", "1h")}}
			return callNodeAPI(ctx, r, dispatch, nid, http.MethodGet, fmt.Sprintf("/api/v1/nodes/%s/monitor/history", nid), q, nil)
		},
	})

	s.addTool(toolDef{
		Name:        "list_plugins",
		Description: "Inspect installed and available plugins in ZeroPanel Plugin Store (Nginx, Caddy, PHP, Java/Python, PostgreSQL, MariaDB, MySQL, Redis, Docker, Fail2ban, FTP).",
		ReadOnly:    true,
		InputSchema: objSchema(map[string]any{"node_id": nodeProp()}),
		Exec: func(ctx context.Context, r *http.Request, _ CallerInfo, args map[string]any, dispatch DispatchFunc) (string, error) {
			nid, err := resolveNodeID(args)
			if err != nil {
				return "", err
			}
			_, sumBytes, err := dispatch(ctx, r, nid, http.MethodGet, fmt.Sprintf("/api/v1/nodes/%s/plugins/summary", nid), nil, nil)
			if err != nil {
				return "", err
			}
			_, appsBytes, _ := dispatch(ctx, r, nid, http.MethodGet, fmt.Sprintf("/api/v1/nodes/%s/apps", nid), nil, nil)
			return fmt.Sprintf("{\n  \"summary\": %s,\n  \"recipe_catalog\": %s\n}", strings.TrimSpace(string(sumBytes)), strings.TrimSpace(string(appsBytes))), nil
		},
	})

	s.addTool(toolDef{
		Name:        "list_processes",
		Description: "List running OS processes on a node, sorted by CPU or memory consumption.",
		ReadOnly:    true,
		InputSchema: objSchema(map[string]any{
			"node_id": nodeProp(),
			"sort": map[string]any{
				"type":        "string",
				"enum":        []string{"cpu", "mem", "pid"},
				"description": "Sort field (default 'cpu')",
				"default":     "cpu",
			},
			"search": map[string]any{
				"type":        "string",
				"description": "Optional process name or command keyword filter",
			},
		}),
		Exec: func(ctx context.Context, r *http.Request, _ CallerInfo, args map[string]any, dispatch DispatchFunc) (string, error) {
			nid, err := resolveNodeID(args)
			if err != nil {
				return "", err
			}
			q := url.Values{"sort": []string{argString(args, "sort", "cpu")}}
			if kw := argString(args, "search", ""); kw != "" {
				q.Set("q", kw)
			}
			return callNodeAPI(ctx, r, dispatch, nid, http.MethodGet, fmt.Sprintf("/api/v1/nodes/%s/processes", nid), q, nil)
		},
	})

	s.addTool(toolDef{
		Name:        "list_listening_ports",
		Description: "List all active TCP and UDP listening ports and their owning PIDs/process names on a node.",
		ReadOnly:    true,
		InputSchema: objSchema(map[string]any{"node_id": nodeProp()}),
		Exec: func(ctx context.Context, r *http.Request, _ CallerInfo, args map[string]any, dispatch DispatchFunc) (string, error) {
			nid, err := resolveNodeID(args)
			if err != nil {
				return "", err
			}
			return callNodeAPI(ctx, r, dispatch, nid, http.MethodGet, fmt.Sprintf("/api/v1/nodes/%s/ports", nid), nil, nil)
		},
	})

	s.addTool(toolDef{
		Name:        "list_services",
		Description: "List systemd / OpenRC system services and their running/enabled states.",
		ReadOnly:    true,
		InputSchema: objSchema(map[string]any{"node_id": nodeProp()}),
		Exec: func(ctx context.Context, r *http.Request, _ CallerInfo, args map[string]any, dispatch DispatchFunc) (string, error) {
			nid, err := resolveNodeID(args)
			if err != nil {
				return "", err
			}
			return callNodeAPI(ctx, r, dispatch, nid, http.MethodGet, fmt.Sprintf("/api/v1/nodes/%s/services", nid), nil, nil)
		},
	})

	s.addTool(toolDef{
		Name:        "get_service_logs",
		Description: "Fetch recent journald or log file lines for a specific system service.",
		ReadOnly:    true,
		InputSchema: objSchema(map[string]any{
			"node_id": nodeProp(),
			"service": map[string]any{"type": "string", "description": "Service unit name, e.g. 'nginx', 'sshd', 'fail2ban'"},
			"lines":   map[string]any{"type": "integer", "description": "Number of recent log lines (default 100, max 500)", "default": 100},
		}, "service"),
		Exec: func(ctx context.Context, r *http.Request, _ CallerInfo, args map[string]any, dispatch DispatchFunc) (string, error) {
			nid, err := resolveNodeID(args)
			if err != nil {
				return "", err
			}
			svc := argString(args, "service", "")
			lines := argInt(args, "lines", 100)
			if lines < 10 {
				lines = 50
			}
			if lines > 500 {
				lines = 500
			}
			q := url.Values{"lines": []string{strconv.Itoa(lines)}}
			return callNodeAPI(ctx, r, dispatch, nid, http.MethodGet, fmt.Sprintf("/api/v1/nodes/%s/services/%s/logs", nid, url.PathEscape(svc)), q, nil)
		},
	})

	s.addTool(toolDef{
		Name:        "list_websites_and_certs",
		Description: "List all hosted websites, active Web server engine (Nginx/Caddy), and SSL/TLS certificates with remaining validity days.",
		ReadOnly:    true,
		InputSchema: objSchema(map[string]any{"node_id": nodeProp()}),
		Exec: func(ctx context.Context, r *http.Request, _ CallerInfo, args map[string]any, dispatch DispatchFunc) (string, error) {
			nid, err := resolveNodeID(args)
			if err != nil {
				return "", err
			}
			_, webBytes, err := dispatch(ctx, r, nid, http.MethodGet, fmt.Sprintf("/api/v1/nodes/%s/webserver", nid), nil, nil)
			if err != nil {
				return "", err
			}
			_, sitesBytes, _ := dispatch(ctx, r, nid, http.MethodGet, fmt.Sprintf("/api/v1/nodes/%s/sites", nid), nil, nil)
			_, certsBytes, _ := dispatch(ctx, r, nid, http.MethodGet, fmt.Sprintf("/api/v1/nodes/%s/certs", nid), nil, nil)
			return fmt.Sprintf("{\n  \"webserver\": %s,\n  \"sites\": %s,\n  \"certificates\": %s\n}",
				strings.TrimSpace(string(webBytes)),
				strings.TrimSpace(string(sitesBytes)),
				strings.TrimSpace(string(certsBytes)),
			), nil
		},
	})

	s.addTool(toolDef{
		Name:        "list_docker_containers",
		Description: "Inspect Docker Engine status, containers list, and Docker Compose projects on a node.",
		ReadOnly:    true,
		InputSchema: objSchema(map[string]any{"node_id": nodeProp()}),
		Exec: func(ctx context.Context, r *http.Request, _ CallerInfo, args map[string]any, dispatch DispatchFunc) (string, error) {
			nid, err := resolveNodeID(args)
			if err != nil {
				return "", err
			}
			_, stBytes, err := dispatch(ctx, r, nid, http.MethodGet, fmt.Sprintf("/api/v1/nodes/%s/docker/status", nid), nil, nil)
			if err != nil {
				return "", err
			}
			_, cBytes, _ := dispatch(ctx, r, nid, http.MethodGet, fmt.Sprintf("/api/v1/nodes/%s/docker/containers", nid), nil, nil)
			_, compBytes, _ := dispatch(ctx, r, nid, http.MethodGet, fmt.Sprintf("/api/v1/nodes/%s/docker/compose", nid), nil, nil)
			return fmt.Sprintf("{\n  \"status\": %s,\n  \"containers\": %s,\n  \"compose_projects\": %s\n}",
				strings.TrimSpace(string(stBytes)),
				strings.TrimSpace(string(cBytes)),
				strings.TrimSpace(string(compBytes)),
			), nil
		},
	})

	s.addTool(toolDef{
		Name:        "get_docker_container_logs",
		Description: "Read recent stdout/stderr logs from a Docker container.",
		ReadOnly:    true,
		InputSchema: objSchema(map[string]any{
			"node_id":      nodeProp(),
			"container_id": map[string]any{"type": "string", "description": "Container ID or name"},
			"tail":         map[string]any{"type": "integer", "description": "Number of tail lines (default 100)", "default": 100},
		}, "container_id"),
		Exec: func(ctx context.Context, r *http.Request, _ CallerInfo, args map[string]any, dispatch DispatchFunc) (string, error) {
			nid, err := resolveNodeID(args)
			if err != nil {
				return "", err
			}
			cid := argString(args, "container_id", "")
			tail := argInt(args, "tail", 100)
			q := url.Values{"tail": []string{strconv.Itoa(tail)}}
			return callNodeAPI(ctx, r, dispatch, nid, http.MethodGet, fmt.Sprintf("/api/v1/nodes/%s/docker/containers/%s/logs", nid, url.PathEscape(cid)), q, nil)
		},
	})

	s.addTool(toolDef{
		Name:        "get_security_status",
		Description: "Inspect firewall backend, firewall rules, and Fail2ban anti-brute-force jails & banned IPs.",
		ReadOnly:    true,
		InputSchema: objSchema(map[string]any{"node_id": nodeProp()}),
		Exec: func(ctx context.Context, r *http.Request, _ CallerInfo, args map[string]any, dispatch DispatchFunc) (string, error) {
			nid, err := resolveNodeID(args)
			if err != nil {
				return "", err
			}
			_, fwBytes, err := dispatch(ctx, r, nid, http.MethodGet, fmt.Sprintf("/api/v1/nodes/%s/firewall", nid), nil, nil)
			if err != nil {
				return "", err
			}
			_, f2bBytes, _ := dispatch(ctx, r, nid, http.MethodGet, fmt.Sprintf("/api/v1/nodes/%s/fail2ban/status", nid), nil, nil)
			return fmt.Sprintf("{\n  \"firewall\": %s,\n  \"fail2ban\": %s\n}",
				strings.TrimSpace(string(fwBytes)),
				strings.TrimSpace(string(f2bBytes)),
			), nil
		},
	})

	s.addTool(toolDef{
		Name:        "list_databases_and_ftp",
		Description: "Inspect installed database engines, SQL databases, database usernames, and FTP (vsftpd) status & accounts (secrets excluded).",
		ReadOnly:    true,
		InputSchema: objSchema(map[string]any{"node_id": nodeProp()}),
		Exec: func(ctx context.Context, r *http.Request, _ CallerInfo, args map[string]any, dispatch DispatchFunc) (string, error) {
			nid, err := resolveNodeID(args)
			if err != nil {
				return "", err
			}
			_, engBytes, _ := dispatch(ctx, r, nid, http.MethodGet, fmt.Sprintf("/api/v1/nodes/%s/databases/engines", nid), nil, nil)
			_, dbBytes, _ := dispatch(ctx, r, nid, http.MethodGet, fmt.Sprintf("/api/v1/nodes/%s/databases", nid), nil, nil)
			_, ftpBytes, _ := dispatch(ctx, r, nid, http.MethodGet, fmt.Sprintf("/api/v1/nodes/%s/ftp/status", nid), nil, nil)
			return fmt.Sprintf("{\n  \"db_engines\": %s,\n  \"databases\": %s,\n  \"ftp\": %s\n}",
				strings.TrimSpace(string(engBytes)),
				strings.TrimSpace(string(dbBytes)),
				strings.TrimSpace(string(ftpBytes)),
			), nil
		},
	})

	s.addTool(toolDef{
		Name:        "list_cron_jobs",
		Description: "List scheduled cron jobs and their recent execution status.",
		ReadOnly:    true,
		InputSchema: objSchema(map[string]any{"node_id": nodeProp()}),
		Exec: func(ctx context.Context, r *http.Request, _ CallerInfo, args map[string]any, dispatch DispatchFunc) (string, error) {
			nid, err := resolveNodeID(args)
			if err != nil {
				return "", err
			}
			return callNodeAPI(ctx, r, dispatch, nid, http.MethodGet, fmt.Sprintf("/api/v1/nodes/%s/cron/jobs", nid), nil, nil)
		},
	})

	s.addTool(toolDef{
		Name:        "list_directory",
		Description: "List files and directories inside an allowed path on the server (sensitive credential directories are blocked).",
		ReadOnly:    true,
		InputSchema: objSchema(map[string]any{
			"node_id": nodeProp(),
			"path":    map[string]any{"type": "string", "description": "Absolute directory path, e.g. '/var/www' or '/var/log'"},
		}, "path"),
		Exec: func(ctx context.Context, r *http.Request, _ CallerInfo, args map[string]any, dispatch DispatchFunc) (string, error) {
			nid, err := resolveNodeID(args)
			if err != nil {
				return "", err
			}
			p := argString(args, "path", "/")
			if IsSensitivePathBlockedForMCP(p) {
				return "", fmt.Errorf("access denied: %q is a protected credential directory", p)
			}
			q := url.Values{"path": []string{p}}
			return callNodeAPI(ctx, r, dispatch, nid, http.MethodGet, fmt.Sprintf("/api/v1/nodes/%s/files/list", nid), q, nil)
		},
	})

	s.addTool(toolDef{
		Name:        "read_text_file",
		Description: "Read a non-secret configuration or log text file on the server (panel master keys, SQLite DB, /etc/shadow, and private keys are strictly blocked).",
		ReadOnly:    true,
		InputSchema: objSchema(map[string]any{
			"node_id": nodeProp(),
			"path":    map[string]any{"type": "string", "description": "Absolute file path, e.g. '/etc/nginx/nginx.conf'"},
		}, "path"),
		Exec: func(ctx context.Context, r *http.Request, _ CallerInfo, args map[string]any, dispatch DispatchFunc) (string, error) {
			nid, err := resolveNodeID(args)
			if err != nil {
				return "", err
			}
			p := argString(args, "path", "")
			if IsSensitivePathBlockedForMCP(p) {
				return "", fmt.Errorf("access denied: reading sensitive key/credential file %q via MCP is prohibited", p)
			}
			q := url.Values{"path": []string{p}}
			return callNodeAPI(ctx, r, dispatch, nid, http.MethodGet, fmt.Sprintf("/api/v1/nodes/%s/files/content", nid), q, nil)
		},
	})

	s.addTool(toolDef{
		Name:        "get_task_status",
		Description: "Check progress percentage, status, and live output logs of an asynchronous panel task (e.g. plugin installation or backup).",
		ReadOnly:    true,
		InputSchema: objSchema(map[string]any{
			"node_id": nodeProp(),
			"task_id": map[string]any{"type": "string", "description": "Task ID returned by an async operation"},
		}, "task_id"),
		Exec: func(ctx context.Context, r *http.Request, _ CallerInfo, args map[string]any, dispatch DispatchFunc) (string, error) {
			nid, err := resolveNodeID(args)
			if err != nil {
				return "", err
			}
			tid := argString(args, "task_id", "")
			path := fmt.Sprintf("/api/v1/tasks/%s", url.PathEscape(tid))
			if nid != "local" {
				path = fmt.Sprintf("/api/v1/nodes/%s/tasks/%s", nid, url.PathEscape(tid))
			}
			return callNodeAPI(ctx, r, dispatch, nid, http.MethodGet, path, nil, nil)
		},
	})

	// ================= CONTROLLED OPERATIONS TOOLS (7) — require mcp:ops or * =================

	s.addTool(toolDef{
		Name:        "manage_service",
		Description: "Start, stop, restart, or reload a system service (stopping 'zeropanel' or 'sshd' is blocked to prevent self-lockout).",
		ReadOnly:    false,
		InputSchema: objSchema(map[string]any{
			"node_id": nodeProp(),
			"service": map[string]any{"type": "string", "description": "Service name, e.g. 'nginx', 'caddy', 'redis', 'fail2ban'"},
			"action":  map[string]any{"type": "string", "enum": []string{"start", "stop", "restart", "reload"}},
		}, "service", "action"),
		Exec: func(ctx context.Context, r *http.Request, _ CallerInfo, args map[string]any, dispatch DispatchFunc) (string, error) {
			nid, err := resolveNodeID(args)
			if err != nil {
				return "", err
			}
			svc := strings.ToLower(argString(args, "service", ""))
			act := strings.ToLower(argString(args, "action", ""))
			if act == "stop" && (svc == "zeropanel" || svc == "sshd" || svc == "ssh") {
				return "", fmt.Errorf("safety guardrail: stopping %q via MCP is prohibited to prevent server/panel lockout", svc)
			}
			return callNodeAPI(ctx, r, dispatch, nid, http.MethodPost,
				fmt.Sprintf("/api/v1/nodes/%s/services/%s/%s", nid, url.PathEscape(svc), url.PathEscape(act)), nil, map[string]any{})
		},
	})

	s.addTool(toolDef{
		Name:        "manage_docker",
		Description: "Start, stop, or restart a Docker container or Docker Compose project.",
		ReadOnly:    false,
		InputSchema: objSchema(map[string]any{
			"node_id":     nodeProp(),
			"target_type": map[string]any{"type": "string", "enum": []string{"container", "compose"}},
			"id":          map[string]any{"type": "string", "description": "Container ID/name or numeric Compose project ID"},
			"action":      map[string]any{"type": "string", "enum": []string{"start", "stop", "restart", "up", "down"}},
		}, "target_type", "id", "action"),
		Exec: func(ctx context.Context, r *http.Request, _ CallerInfo, args map[string]any, dispatch DispatchFunc) (string, error) {
			nid, err := resolveNodeID(args)
			if err != nil {
				return "", err
			}
			tType := argString(args, "target_type", "container")
			targetID := argString(args, "id", "")
			act := argString(args, "action", "restart")
			if tType == "compose" {
				return callNodeAPI(ctx, r, dispatch, nid, http.MethodPost,
					fmt.Sprintf("/api/v1/nodes/%s/docker/compose/%s/action", nid, url.PathEscape(targetID)),
					nil, map[string]any{"action": act})
			}
			return callNodeAPI(ctx, r, dispatch, nid, http.MethodPost,
				fmt.Sprintf("/api/v1/nodes/%s/docker/containers/%s/action", nid, url.PathEscape(targetID)),
				nil, map[string]any{"action": act})
		},
	})

	s.addTool(toolDef{
		Name:        "manage_firewall_rule",
		Description: "Add or delete a firewall port/IP rule (supports 'tcp', 'udp', and dual 'tcp+udp'; self-lockout rules against SSH and panel port are automatically rejected).",
		ReadOnly:    false,
		InputSchema: objSchema(map[string]any{
			"node_id":    nodeProp(),
			"operation":  map[string]any{"type": "string", "enum": []string{"add", "delete"}},
			"rule_id":    map[string]any{"type": "integer", "description": "Rule ID (required when operation='delete')"},
			"rule_type":  map[string]any{"type": "string", "enum": []string{"port", "ip"}, "default": "port"},
			"action":     map[string]any{"type": "string", "enum": []string{"allow", "drop"}, "default": "allow"},
			"proto":      map[string]any{"type": "string", "enum": []string{"tcp", "udp", "tcp+udp"}, "default": "tcp"},
			"port_range": map[string]any{"type": "string", "description": "Port or range such as '443' or '8000-8010'"},
			"source_ip":  map[string]any{"type": "string", "description": "Optional source IP or CIDR"},
			"remark":     map[string]any{"type": "string", "description": "Rule remark"},
		}, "operation"),
		Exec: func(ctx context.Context, r *http.Request, _ CallerInfo, args map[string]any, dispatch DispatchFunc) (string, error) {
			nid, err := resolveNodeID(args)
			if err != nil {
				return "", err
			}
			op := argString(args, "operation", "")
			if op == "delete" {
				rid := argInt(args, "rule_id", 0)
				if rid <= 0 {
					return "", fmt.Errorf("rule_id is required for delete")
				}
				return callNodeAPI(ctx, r, dispatch, nid, http.MethodDelete, fmt.Sprintf("/api/v1/nodes/%s/firewall/rules/%d", nid, rid), nil, nil)
			}
			payload := map[string]any{
				"rule_type":  argString(args, "rule_type", "port"),
				"action":     argString(args, "action", "allow"),
				"proto":      argString(args, "proto", "tcp"),
				"port_range": argString(args, "port_range", ""),
				"source_ip":  argString(args, "source_ip", ""),
				"remark":     argString(args, "remark", "Managed via MCP"),
			}
			return callNodeAPI(ctx, r, dispatch, nid, http.MethodPost, fmt.Sprintf("/api/v1/nodes/%s/firewall/rules", nid), nil, payload)
		},
	})

	s.addTool(toolDef{
		Name:        "manage_fail2ban_ip",
		Description: "Manually ban or unban an attacker IP address in a Fail2ban jail (default jail 'sshd').",
		ReadOnly:    false,
		InputSchema: objSchema(map[string]any{
			"node_id":   nodeProp(),
			"operation": map[string]any{"type": "string", "enum": []string{"ban", "unban"}},
			"ip":        map[string]any{"type": "string", "description": "IPv4 or IPv6 address to ban or unban"},
			"jail":      map[string]any{"type": "string", "description": "Jail name (default 'sshd')", "default": "sshd"},
		}, "operation", "ip"),
		Exec: func(ctx context.Context, r *http.Request, _ CallerInfo, args map[string]any, dispatch DispatchFunc) (string, error) {
			nid, err := resolveNodeID(args)
			if err != nil {
				return "", err
			}
			op := argString(args, "operation", "")
			if op != "ban" && op != "unban" {
				return "", fmt.Errorf("operation must be 'ban' or 'unban'")
			}
			payload := map[string]any{
				"jail": argString(args, "jail", "sshd"),
				"ip":   argString(args, "ip", ""),
			}
			return callNodeAPI(ctx, r, dispatch, nid, http.MethodPost, fmt.Sprintf("/api/v1/nodes/%s/fail2ban/%s", nid, op), nil, payload)
		},
	})

	s.addTool(toolDef{
		Name:        "create_website",
		Description: "Create and deploy a static, reverse-proxy, or PHP website on Nginx/Caddy.",
		ReadOnly:    false,
		InputSchema: objSchema(map[string]any{
			"node_id":        nodeProp(),
			"name":           map[string]any{"type": "string", "description": "Site display name"},
			"domains":        map[string]any{"type": "array", "items": map[string]any{"type": "string"}, "description": "Domain names, e.g. ['app.example.com']"},
			"site_type":      map[string]any{"type": "string", "enum": []string{"static", "proxy", "php"}, "default": "static"},
			"root_dir":       map[string]any{"type": "string", "description": "Document root for static/PHP sites, e.g. '/var/www/app'"},
			"proxy_upstream": map[string]any{"type": "string", "description": "Upstream URL for proxy sites, e.g. 'http://127.0.0.1:3000'"},
			"php_version":    map[string]any{"type": "string", "description": "PHP version for PHP sites, e.g. '8.3'"},
		}, "name", "domains", "site_type"),
		Exec: func(ctx context.Context, r *http.Request, _ CallerInfo, args map[string]any, dispatch DispatchFunc) (string, error) {
			nid, err := resolveNodeID(args)
			if err != nil {
				return "", err
			}
			payload := map[string]any{
				"name":           argString(args, "name", ""),
				"domains":        argStringSlice(args, "domains"),
				"site_type":      argString(args, "site_type", "static"),
				"root_dir":       argString(args, "root_dir", ""),
				"proxy_upstream": argString(args, "proxy_upstream", ""),
				"php_version":    argString(args, "php_version", ""),
			}
			return callNodeAPI(ctx, r, dispatch, nid, http.MethodPost, fmt.Sprintf("/api/v1/nodes/%s/sites", nid), nil, payload)
		},
	})

	s.addTool(toolDef{
		Name:        "run_maintenance_action",
		Description: "Trigger an immediate SQL database backup ('backup_database') or run an existing cron job immediately ('run_cron_job').",
		ReadOnly:    false,
		InputSchema: objSchema(map[string]any{
			"node_id":   nodeProp(),
			"action":    map[string]any{"type": "string", "enum": []string{"backup_database", "run_cron_job"}},
			"target_id": map[string]any{"type": "integer", "description": "Database ID or Cron Job ID"},
		}, "action", "target_id"),
		Exec: func(ctx context.Context, r *http.Request, _ CallerInfo, args map[string]any, dispatch DispatchFunc) (string, error) {
			nid, err := resolveNodeID(args)
			if err != nil {
				return "", err
			}
			act := argString(args, "action", "")
			tid := argInt(args, "target_id", 0)
			if tid <= 0 {
				return "", fmt.Errorf("target_id must be a positive integer")
			}
			if act == "backup_database" {
				return callNodeAPI(ctx, r, dispatch, nid, http.MethodPost, fmt.Sprintf("/api/v1/nodes/%s/databases/%d/backup", nid, tid), nil, map[string]any{})
			}
			return callNodeAPI(ctx, r, dispatch, nid, http.MethodPost, fmt.Sprintf("/api/v1/nodes/%s/cron/jobs/%d/run", nid, tid), nil, map[string]any{})
		},
	})

	s.addTool(toolDef{
		Name:        "install_plugin",
		Description: "Submit an async installation task for a ZeroPanel Plugin Store component (use get_task_status with the returned task_id to follow progress).",
		ReadOnly:    false,
		InputSchema: objSchema(map[string]any{
			"node_id": nodeProp(),
			"plugin": map[string]any{
				"type":        "string",
				"enum":        []string{"nginx", "caddy", "fail2ban", "ftp", "docker", "postgresql", "mariadb", "mysql", "redis", "memcached"},
				"description": "Plugin ID to install",
			},
			"version": map[string]any{
				"type":        "string",
				"description": "Optional version/track (e.g. 'mainline'/'stable'/'distro' for nginx, '2.9.1'/'distro' for caddy, '17'/'16' for postgresql, '7.4' for redis)",
			},
		}, "plugin"),
		Exec: func(ctx context.Context, r *http.Request, _ CallerInfo, args map[string]any, dispatch DispatchFunc) (string, error) {
			nid, err := resolveNodeID(args)
			if err != nil {
				return "", err
			}
			plug := strings.ToLower(argString(args, "plugin", ""))
			ver := argString(args, "version", "")
			switch plug {
			case "nginx", "caddy":
				return callNodeAPI(ctx, r, dispatch, nid, http.MethodPost, fmt.Sprintf("/api/v1/nodes/%s/webserver/install", nid), nil, map[string]any{
					"engine":  plug,
					"version": ver,
				})
			case "fail2ban":
				return callNodeAPI(ctx, r, dispatch, nid, http.MethodPost, fmt.Sprintf("/api/v1/nodes/%s/fail2ban/install", nid), nil, map[string]any{})
			case "ftp":
				return callNodeAPI(ctx, r, dispatch, nid, http.MethodPost, fmt.Sprintf("/api/v1/nodes/%s/ftp/install", nid), nil, map[string]any{})
			case "docker":
				src := "docker-ce"
				if ver == "distro" {
					src = "distro"
				}
				return callNodeAPI(ctx, r, dispatch, nid, http.MethodPost, fmt.Sprintf("/api/v1/nodes/%s/docker/install", nid), nil, map[string]any{
					"source": src,
				})
			case "postgresql", "mariadb", "mysql", "redis", "memcached":
				params := map[string]string{}
				if ver != "" {
					params["db_version"] = ver
				}
				return callNodeAPI(ctx, r, dispatch, nid, http.MethodPost, fmt.Sprintf("/api/v1/nodes/%s/apps/%s/install", nid, plug), nil, map[string]any{
					"params": params,
				})
			default:
				return "", fmt.Errorf("unsupported plugin %q", plug)
			}
		},
	})
}
