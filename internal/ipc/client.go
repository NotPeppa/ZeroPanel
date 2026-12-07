package ipc

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net"
	"net/http"
	"time"
)

type CoreStatus struct {
	Status        string `json:"status"`
	Version       string `json:"version"`
	Role          string `json:"role"`
	SafeMode      bool   `json:"safe_mode"`
	TLSMode       string `json:"tls_mode"`
	CorePID       int    `json:"core_pid"`
	GatewayPID    int    `json:"gateway_pid"`
	AdminUsername string `json:"admin_username"`
	AccessURL     string `json:"access_url"`
	UptimeSec     int64  `json:"uptime_sec"`
}

// Client communicates with the local Core process over core.sock.
type Client struct {
	sockPath string
	httpCli  *http.Client
}

func NewClient(sockPath string) *Client {
	transport := &http.Transport{
		DialContext: func(ctx context.Context, _, _ string) (net.Conn, error) {
			var d net.Dialer
			return d.DialContext(ctx, "unix", sockPath)
		},
	}
	return &Client{
		sockPath: sockPath,
		httpCli: &http.Client{
			Transport: transport,
			Timeout:   5 * time.Second,
		},
	}
}

func (c *Client) Health(ctx context.Context) (*CoreStatus, error) {
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, "http://core/_health", nil)
	if err != nil {
		return nil, err
	}
	resp, err := c.httpCli.Do(req)
	if err != nil {
		return nil, err
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		body, _ := io.ReadAll(io.LimitReader(resp.Body, 4096))
		return nil, fmt.Errorf("health status %d: %s", resp.StatusCode, string(body))
	}
	var st CoreStatus
	if err := json.NewDecoder(resp.Body).Decode(&st); err != nil {
		return nil, err
	}
	return &st, nil
}

func (c *Client) CLIStatus(ctx context.Context) (*CoreStatus, error) {
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, "http://core/_cli/status", nil)
	if err != nil {
		return nil, err
	}
	resp, err := c.httpCli.Do(req)
	if err != nil {
		return nil, err
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		body, _ := io.ReadAll(io.LimitReader(resp.Body, 4096))
		return nil, fmt.Errorf("cli status %d: %s", resp.StatusCode, string(body))
	}
	var st CoreStatus
	if err := json.NewDecoder(resp.Body).Decode(&st); err != nil {
		return nil, err
	}
	return &st, nil
}

func (c *Client) PostJSON(ctx context.Context, path string, reqBody any, respOut any) error {
	var bodyReader io.Reader
	if reqBody != nil {
		b, err := json.Marshal(reqBody)
		if err != nil {
			return err
		}
		bodyReader = bytes.NewReader(b)
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, "http://core"+path, bodyReader)
	if err != nil {
		return err
	}
	req.Header.Set("Content-Type", "application/json")
	resp, err := c.httpCli.Do(req)
	if err != nil {
		return err
	}
	defer resp.Body.Close()
	if resp.StatusCode >= 300 {
		raw, _ := io.ReadAll(io.LimitReader(resp.Body, 4096))
		return fmt.Errorf("core error (%d): %s", resp.StatusCode, string(raw))
	}
	if respOut != nil {
		return json.NewDecoder(resp.Body).Decode(respOut)
	}
	return nil
}
