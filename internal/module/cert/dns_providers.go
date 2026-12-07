package cert

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"time"

	"github.com/go-acme/lego/v4/challenge/dns01"
)

// webrootProvider implements lego's HTTP-01 challenge.Provider by writing tokens directly into acme-webroot (§6 & §9.2).
type webrootProvider struct {
	webroot string
}

func newWebrootProvider(webroot string) *webrootProvider {
	return &webrootProvider{webroot: webroot}
}

func (p *webrootProvider) Present(domain, token, keyAuth string) error {
	challengeDir := filepath.Join(p.webroot, ".well-known", "acme-challenge")
	if err := os.MkdirAll(challengeDir, 0o755); err != nil {
		return err
	}
	target := filepath.Join(challengeDir, filepath.Base(token))
	return os.WriteFile(target, []byte(keyAuth), 0o644)
}

func (p *webrootProvider) CleanUp(domain, token, keyAuth string) error {
	target := filepath.Join(p.webroot, ".well-known", "acme-challenge", filepath.Base(token))
	_ = os.Remove(target)
	return nil
}

// buildDNSProvider creates a zero-SDK HTTP DNS-01 provider from decrypted credentials JSON.
func buildDNSProvider(provider string, rawCreds []byte) (interface {
	Present(domain, token, keyAuth string) error
	CleanUp(domain, token, keyAuth string) error
}, error) {
	var kv map[string]string
	if err := json.Unmarshal(rawCreds, &kv); err != nil {
		return nil, fmt.Errorf("解析 DNS 凭据失败: %w", err)
	}

	switch strings.ToLower(strings.TrimSpace(provider)) {
	case "cloudflare":
		tok := strings.TrimSpace(kv["api_token"])
		if tok == "" {
			return nil, errors.New("Cloudflare 需要提供 api_token")
		}
		return &cloudflareDNSProvider{
			apiToken:  tok,
			httpCli:   &http.Client{Timeout: 20 * time.Second},
			recordIDs: make(map[string]cfRecordRef),
		}, nil

	case "webhook":
		endpoint := strings.TrimSpace(kv["endpoint"])
		if endpoint == "" {
			return nil, errors.New("Webhook DNS 需要提供 endpoint URL")
		}
		return &webhookDNSProvider{
			endpoint: endpoint,
			secret:   kv["secret"],
			httpCli:  &http.Client{Timeout: 20 * time.Second},
		}, nil

	default:
		return nil, fmt.Errorf("暂不支持的 DNS 服务商 %q (当前内置支持 cloudflare / webhook)", provider)
	}
}

type cfRecordRef struct {
	zoneID   string
	recordID string
}

type cloudflareDNSProvider struct {
	apiToken  string
	httpCli   *http.Client
	mu        sync.Mutex
	recordIDs map[string]cfRecordRef
}

func (c *cloudflareDNSProvider) Present(domain, token, keyAuth string) error {
	info := dns01.GetChallengeInfo(domain, keyAuth)
	fqdn := strings.TrimSuffix(info.EffectiveFQDN, ".")

	zoneID, err := c.findZoneID(fqdn)
	if err != nil {
		return err
	}

	payload, _ := json.Marshal(map[string]any{
		"type":    "TXT",
		"name":    fqdn,
		"content": info.Value,
		"ttl":     120,
	})
	req, err := http.NewRequest(http.MethodPost, fmt.Sprintf("https://api.cloudflare.com/client/v4/zones/%s/dns_records", zoneID), bytes.NewReader(payload))
	if err != nil {
		return err
	}
	req.Header.Set("Authorization", "Bearer "+c.apiToken)
	req.Header.Set("Content-Type", "application/json")

	resp, err := c.httpCli.Do(req)
	if err != nil {
		return err
	}
	defer resp.Body.Close()
	body, _ := io.ReadAll(io.LimitReader(resp.Body, 16384))
	if resp.StatusCode >= 300 {
		return fmt.Errorf("cloudflare create TXT failed (%d): %s", resp.StatusCode, string(body))
	}
	var parsed struct {
		Result struct {
			ID string `json:"id"`
		} `json:"result"`
	}
	_ = json.Unmarshal(body, &parsed)
	if parsed.Result.ID != "" {
		c.mu.Lock()
		c.recordIDs[token] = cfRecordRef{zoneID: zoneID, recordID: parsed.Result.ID}
		c.mu.Unlock()
	}
	return nil
}

func (c *cloudflareDNSProvider) CleanUp(domain, token, keyAuth string) error {
	c.mu.Lock()
	ref, ok := c.recordIDs[token]
	delete(c.recordIDs, token)
	c.mu.Unlock()
	if !ok {
		return nil
	}
	req, err := http.NewRequest(http.MethodDelete, fmt.Sprintf("https://api.cloudflare.com/client/v4/zones/%s/dns_records/%s", ref.zoneID, ref.recordID), nil)
	if err != nil {
		return nil
	}
	req.Header.Set("Authorization", "Bearer "+c.apiToken)
	resp, err := c.httpCli.Do(req)
	if err == nil {
		_ = resp.Body.Close()
	}
	return nil
}

func (c *cloudflareDNSProvider) findZoneID(fqdn string) (string, error) {
	parts := strings.Split(fqdn, ".")
	for i := 0; i <= len(parts)-2; i++ {
		candidate := strings.Join(parts[i:], ".")
		req, err := http.NewRequest(http.MethodGet, "https://api.cloudflare.com/client/v4/zones?name="+candidate, nil)
		if err != nil {
			return "", err
		}
		req.Header.Set("Authorization", "Bearer "+c.apiToken)
		resp, err := c.httpCli.Do(req)
		if err != nil {
			return "", err
		}
		body, _ := io.ReadAll(io.LimitReader(resp.Body, 16384))
		_ = resp.Body.Close()
		var parsed struct {
			Result []struct {
				ID string `json:"id"`
			} `json:"result"`
		}
		if json.Unmarshal(body, &parsed) == nil && len(parsed.Result) > 0 && parsed.Result[0].ID != "" {
			return parsed.Result[0].ID, nil
		}
	}
	return "", fmt.Errorf("未能在 Cloudflare 账户中找到域名 %s 对应的托管 Zone", fqdn)
}

type webhookDNSProvider struct {
	endpoint string
	secret   string
	httpCli  *http.Client
}

func (w *webhookDNSProvider) Present(domain, token, keyAuth string) error {
	return w.post("present", domain, token, keyAuth)
}

func (w *webhookDNSProvider) CleanUp(domain, token, keyAuth string) error {
	return w.post("cleanup", domain, token, keyAuth)
}

func (w *webhookDNSProvider) post(action, domain, token, keyAuth string) error {
	info := dns01.GetChallengeInfo(domain, keyAuth)
	payload, _ := json.Marshal(map[string]string{
		"action": action,
		"domain": domain,
		"fqdn":   info.EffectiveFQDN,
		"value":  info.Value,
		"token":  token,
	})
	req, err := http.NewRequest(http.MethodPost, w.endpoint, bytes.NewReader(payload))
	if err != nil {
		return err
	}
	req.Header.Set("Content-Type", "application/json")
	if w.secret != "" {
		req.Header.Set("X-Webhook-Secret", w.secret)
	}
	resp, err := w.httpCli.Do(req)
	if err != nil {
		return err
	}
	defer resp.Body.Close()
	if resp.StatusCode >= 300 {
		return fmt.Errorf("webhook DNS %s returned HTTP %d", action, resp.StatusCode)
	}
	return nil
}
