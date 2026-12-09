package security

import (
	"net/http"
	"net/http/httptest"
	"testing"
)

func TestExtractRealClientIP(t *testing.T) {
	t.Run("direct external client ignores spoofed headers", func(t *testing.T) {
		req := httptest.NewRequest(http.MethodGet, "https://example.com/", nil)
		req.RemoteAddr = "198.51.100.42:54321"
		req.Header.Set("X-Real-IP", "1.1.1.1")
		req.Header.Set("X-Forwarded-For", "1.1.1.1, 8.8.8.8")
		req.Header.Set("CF-Connecting-IP", "1.1.1.1")

		if got := ExtractRealClientIP(req); got != "198.51.100.42" {
			t.Fatalf("got %q, want 198.51.100.42", got)
		}
	})

	t.Run("local nginx X-Real-IP unwraps real remote IP and resists spoofed XFF/CF headers", func(t *testing.T) {
		req := httptest.NewRequest(http.MethodGet, "http://127.0.0.1:9800/_tunnel/ws", nil)
		req.RemoteAddr = "127.0.0.1:48210"
		req.Header.Set("X-Real-IP", "203.0.113.88")
		req.Header.Set("X-Forwarded-For", "1.2.3.4, 203.0.113.88")
		req.Header.Set("CF-Connecting-IP", "1.2.3.4")

		if got := ExtractRealClientIP(req); got != "203.0.113.88" {
			t.Fatalf("got %q, want 203.0.113.88", got)
		}
	})

	t.Run("local caddy X-Forwarded-For uses rightmost non-loopback peer", func(t *testing.T) {
		req := httptest.NewRequest(http.MethodGet, "http://[::1]:9800/", nil)
		req.RemoteAddr = "[::1]:50112"
		req.Header.Set("X-Forwarded-For", "9.9.9.9, 198.51.100.77")

		if got := ExtractRealClientIP(req); got != "198.51.100.77" {
			t.Fatalf("got %q, want 198.51.100.77", got)
		}
	})

	t.Run("cloudflare CDN -> local nginx -> zeropanel unwraps CF-Connecting-IP", func(t *testing.T) {
		req := httptest.NewRequest(http.MethodGet, "http://127.0.0.1:9800/", nil)
		req.RemoteAddr = "127.0.0.1:39912"
		req.Header.Set("X-Real-IP", "172.70.110.15") // Cloudflare edge CIDR 172.64.0.0/13
		req.Header.Set("X-Forwarded-For", "203.0.113.199, 172.70.110.15")
		req.Header.Set("CF-Connecting-IP", "203.0.113.199")

		if got := ExtractRealClientIP(req); got != "203.0.113.199" {
			t.Fatalf("got %q, want 203.0.113.199", got)
		}
	})

	t.Run("pure localhost request without proxy headers keeps 127.0.0.1", func(t *testing.T) {
		req := httptest.NewRequest(http.MethodGet, "http://127.0.0.1:9800/", nil)
		req.RemoteAddr = "127.0.0.1:60001"

		if got := ExtractRealClientIP(req); got != "127.0.0.1" {
			t.Fatalf("got %q, want 127.0.0.1", got)
		}
	})

	t.Run("untrusted loopback ignores spoofed X-Real-IP and XFF by default", func(t *testing.T) {
		req := httptest.NewRequest(http.MethodGet, "http://127.0.0.1:9800/", nil)
		req.RemoteAddr = "127.0.0.1:60002"
		req.Header.Set("X-Real-IP", "203.0.113.9")
		req.Header.Set("X-Forwarded-For", "203.0.113.9")
		req.Header.Set("CF-Connecting-IP", "203.0.113.9")

		if got := ExtractRealClientIPWithTrust(req, false); got != "127.0.0.1" {
			t.Fatalf("expected untrusted loopback to ignore spoofed headers and keep 127.0.0.1, got %q", got)
		}
	})
}
