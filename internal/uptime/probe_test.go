package uptime

import (
	"net/http"
	"net/http/httptest"
	"net/url"
	"testing"
)

func TestProbeReachesLocalSiteAndUsesFinalResponse(t *testing.T) {
	site := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/healthy":
			w.WriteHeader(http.StatusNoContent)
		case "/unhealthy":
			w.WriteHeader(http.StatusServiceUnavailable)
		case "/redirect":
			http.Redirect(w, r, "http://"+r.Host+"/healthy", http.StatusFound)
		default:
			http.NotFound(w, r)
		}
	}))
	defer site.Close()

	for _, tc := range []struct {
		path   string
		status string
		code   int
	}{
		{"/healthy", "ok", http.StatusNoContent},
		{"/unhealthy", "failed", http.StatusServiceUnavailable},
		{"/redirect", "ok", http.StatusNoContent},
	} {
		t.Run(tc.path, func(t *testing.T) {
			res := check(t.Context(), probeClient, Target{URL: site.URL + tc.path})
			if res.Status != tc.status || res.Code != tc.code {
				t.Fatalf("unexpected probe: %+v", res)
			}
		})
	}

	t.Run("configured proxy", func(t *testing.T) {
		proxy := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			if r.URL.Host != "intranet" || r.URL.Path != "/health" {
				http.NotFound(w, r)
				return
			}
			w.WriteHeader(http.StatusNoContent)
		}))
		defer proxy.Close()
		proxyURL, err := url.Parse(proxy.URL)
		if err != nil {
			t.Fatal(err)
		}
		transport := probeClient.Transport.(*http.Transport).Clone()
		transport.Proxy = http.ProxyURL(proxyURL)
		client := *probeClient
		client.Transport = transport
		result := check(t.Context(), &client, Target{URL: "http://intranet/health"})
		if result.Status != "ok" || result.Code != http.StatusNoContent {
			t.Fatalf("unexpected proxied probe: %+v", result)
		}
	})
}
