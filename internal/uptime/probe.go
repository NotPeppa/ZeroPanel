package uptime

import (
	"context"
	"crypto/tls"
	"errors"
	"net/http"
	"net/url"
	"strings"
	"sync"
	"time"
)

const (
	MaxTargets   = 32
	Interval     = time.Minute
	BatchTimeout = 45 * time.Second
	AgentPath    = "/_internal/agent/website-probes"
	PlanPath     = "/_internal/website-monitors/plan"
	ReportPath   = "/_internal/website-monitors/report"
)

type Target struct {
	ID  int64  `json:"id"`
	URL string `json:"url"`
}

type Node struct {
	ID   string `json:"id"`
	Name string `json:"name"`
}

type Plan struct {
	Targets []Target `json:"targets"`
	Nodes   []Node   `json:"nodes"`
}

type Probe struct {
	Status    string `json:"status"`
	Code      int    `json:"code,omitempty"`
	LatencyMS int64  `json:"latency_ms,omitempty"`
	Reason    string `json:"reason,omitempty"`
}

type Report struct {
	TargetIDs []int64                    `json:"target_ids"`
	StartedAt time.Time                  `json:"started_at"`
	Results   map[string]map[int64]Probe `json:"results"`
}

type NodeResult struct {
	Node
	Probe
}

type Snapshot struct {
	CheckedAt time.Time    `json:"checked_at"`
	Nodes     []NodeResult `json:"nodes"`
	Failed    int          `json:"failed"`
	Unknown   int          `json:"unknown"`
}

func (s *Snapshot) Normalize() {
	s.Failed, s.Unknown = 0, 0
	for i := range s.Nodes {
		probe := &s.Nodes[i].Probe
		switch {
		case probe.Code == 0 && (probe.Reason == "non_public" || probe.Reason == "invalid_target"):
			// Older probe workers reported blocked targets as failures.
			probe.Status = "unknown"
			s.Unknown++
		case probe.Status == "ok" && probe.Code >= 200 && probe.Code < 300:
			probe.Reason = ""
		case probe.Status == "failed" && (probe.Code == 0 || (probe.Code >= 100 && probe.Code < 200) || (probe.Code >= 300 && probe.Code <= 999)):
			switch probe.Reason {
			case "", "timeout", "request_failed":
			default:
				probe.Reason = "request_failed"
			}
			s.Failed++
		default:
			*probe = Probe{Status: "unknown"}
			s.Unknown++
		}
	}
}

func (s Snapshot) Verdict() string {
	half := len(s.Nodes) / 2
	switch {
	case len(s.Nodes) == 0:
		return "pending"
	case s.Failed > half:
		return "down"
	case s.Failed+s.Unknown > half:
		return "unknown"
	default:
		return "up"
	}
}

func ParseURL(raw string) (*url.URL, error) {
	u, err := url.Parse(strings.TrimSpace(raw))
	if err != nil || len(raw) > 2048 || (u.Scheme != "http" && u.Scheme != "https") ||
		u.Hostname() == "" || u.User != nil || u.Fragment != "" {
		return nil, errors.New("请输入 HTTP(S) URL，且不要包含登录凭据或片段")
	}
	return u, nil
}

var probeClient = &http.Client{
	Timeout: 4 * time.Second,
	Transport: &http.Transport{
		Proxy:                  http.ProxyFromEnvironment,
		DisableKeepAlives:      true,
		DisableCompression:     true,
		TLSClientConfig:        &tls.Config{MinVersion: tls.VersionTLS12},
		MaxResponseHeaderBytes: 64 << 10,
	},
	CheckRedirect: func(req *http.Request, via []*http.Request) error {
		if len(via) >= 5 {
			return errors.New("too many redirects")
		}
		req.Header.Del("Referer")
		_, err := ParseURL(req.URL.String())
		return err
	},
}

func check(ctx context.Context, client *http.Client, target Target) Probe {
	u, err := ParseURL(target.URL)
	if err != nil {
		return Probe{Status: "unknown", Reason: "invalid_target"}
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, u.String(), nil)
	if err != nil {
		return Probe{Status: "unknown", Reason: "invalid_target"}
	}
	req.Header.Set("User-Agent", "ZeroPanel-Uptime")
	started := time.Now()
	resp, err := client.Do(req)
	result := Probe{Status: "failed", LatencyMS: time.Since(started).Milliseconds()}
	if err != nil {
		result.Reason = "request_failed"
		if errors.Is(err, context.DeadlineExceeded) {
			result.Reason = "timeout"
		}
		return result
	}
	_ = resp.Body.Close()
	result.Code = resp.StatusCode
	if result.Code >= 200 && result.Code < 300 {
		result.Status = "ok"
	}
	return result
}

var probeSlots = make(chan struct{}, 4)

func CheckBatch(ctx context.Context, targets []Target) map[int64]Probe {
	results := make([]Probe, len(targets))
	var workers sync.WaitGroup
	for i, target := range targets {
		workers.Go(func() {
			select {
			case probeSlots <- struct{}{}:
				defer func() { <-probeSlots }()
				results[i] = check(ctx, probeClient, target)
			case <-ctx.Done():
			}
		})
	}
	workers.Wait()

	batch := make(map[int64]Probe, len(targets))
	if ctx.Err() == nil {
		for i, target := range targets {
			batch[target.ID] = results[i]
		}
	}
	return batch
}
