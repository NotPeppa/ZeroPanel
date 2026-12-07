package mcp

import (
	"bufio"
	"bytes"
	"context"
	"crypto/tls"
	"encoding/json"
	"fmt"
	"io"
	"net"
	"net/http"
	"os"
	"strings"
	"time"
)

type StdioOptions struct {
	ServerURL  string       // e.g. "https://1.2.3.4:9800/a8f3k2x9q7" (empty -> use UnixSocket)
	APIKey     string       // e.g. "zp_live_..."
	Insecure   bool         // Allow self-signed TLS cert on remote ZeroPanel
	UnixSocket string       // Local core.sock path when ServerURL is empty
	HTTPClient *http.Client // Optional custom HTTP client (used by unit tests)
}

// RunStdioBridge bridges MCP stdio (line-delimited JSON-RPC 2.0 on stdin/stdout) to ZeroPanel's MCP HTTP or Unix socket endpoint.
func RunStdioBridge(ctx context.Context, opts StdioOptions, in io.Reader, out io.Writer) error {
	if in == nil {
		in = os.Stdin
	}
	if out == nil {
		out = os.Stdout
	}

	var targetEndpoint string
	var cli *http.Client

	rawURL := strings.TrimRight(strings.TrimSpace(opts.ServerURL), "/")
	if rawURL != "" {
		if strings.HasSuffix(rawURL, "/api/v1/mcp") {
			targetEndpoint = rawURL
		} else {
			targetEndpoint = rawURL + "/api/v1/mcp"
		}
		if opts.HTTPClient != nil {
			cli = opts.HTTPClient
		} else {
			cli = &http.Client{
				Timeout: 60 * time.Second,
				Transport: &http.Transport{
					TLSClientConfig: &tls.Config{
						MinVersion:         tls.VersionTLS12,
						InsecureSkipVerify: opts.Insecure,
					},
				},
			}
		}
	} else if strings.TrimSpace(opts.UnixSocket) != "" {
		sockPath := strings.TrimSpace(opts.UnixSocket)
		targetEndpoint = "http://core/_cli/mcp"
		if opts.HTTPClient != nil {
			cli = opts.HTTPClient
		} else {
			cli = &http.Client{
				Timeout: 60 * time.Second,
				Transport: &http.Transport{
					DialContext: func(dCtx context.Context, _, _ string) (net.Conn, error) {
						var d net.Dialer
						return d.DialContext(dCtx, "unix", sockPath)
					},
				},
			}
		}
	} else {
		return fmt.Errorf("zp mcp requires --url <https://host:port/entry> --api-key <zp_live_...> (or local running core.sock)")
	}

	sc := bufio.NewScanner(in)
	sc.Buffer(make([]byte, 64*1024), 4*1024*1024)

	for sc.Scan() {
		line := bytes.TrimSpace(sc.Bytes())
		if len(line) == 0 {
			continue
		}

		req, err := http.NewRequestWithContext(ctx, http.MethodPost, targetEndpoint, bytes.NewReader(line))
		if err != nil {
			continue
		}
		req.Header.Set("Content-Type", "application/json")
		if strings.TrimSpace(opts.APIKey) != "" {
			req.Header.Set("Authorization", "Bearer "+strings.TrimSpace(opts.APIKey))
		}

		resp, err := cli.Do(req)
		if err != nil {
			writeStdioFallbackError(out, line, fmt.Sprintf("ZeroPanel MCP transport error: %v", err))
			continue
		}
		bodyBytes, _ := io.ReadAll(io.LimitReader(resp.Body, 4*1024*1024))
		_ = resp.Body.Close()

		if resp.StatusCode == http.StatusAccepted || len(bytes.TrimSpace(bodyBytes)) == 0 {
			continue // JSON-RPC notification -> no stdout response
		}
		if resp.StatusCode >= 400 {
			writeStdioFallbackError(out, line, fmt.Sprintf("ZeroPanel MCP HTTP %d: %s", resp.StatusCode, strings.TrimSpace(string(bodyBytes))))
			continue
		}

		var compact bytes.Buffer
		if err := json.Compact(&compact, bytes.TrimSpace(bodyBytes)); err == nil {
			compact.WriteByte('\n')
			_, _ = out.Write(compact.Bytes())
		} else {
			clean := bytes.ReplaceAll(bytes.TrimSpace(bodyBytes), []byte("\n"), []byte(" "))
			_, _ = out.Write(append(clean, '\n'))
		}
	}
	return sc.Err()
}

func writeStdioFallbackError(out io.Writer, rawReq []byte, msg string) {
	var parsed struct {
		ID json.RawMessage `json:"id"`
	}
	if json.Unmarshal(rawReq, &parsed) != nil || len(bytes.TrimSpace(parsed.ID)) == 0 {
		return // Never emit error responses for notifications without an ID
	}
	resp := rpcResponse{
		JSONRPC: "2.0",
		ID:      parsed.ID,
		Error:   &rpcError{Code: -32603, Message: msg},
	}
	if b, err := json.Marshal(resp); err == nil {
		_, _ = out.Write(append(b, '\n'))
	}
}
