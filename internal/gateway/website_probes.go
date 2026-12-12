package gateway

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"sync"
	"time"

	"github.com/NotPeppa/ZeroPanel/internal/ipc"
	"github.com/NotPeppa/ZeroPanel/internal/uptime"
)

func (g *Gateway) runWebsiteProbes(ctx context.Context) {
	ticker := time.NewTicker(uptime.Interval)
	defer ticker.Stop()

	for ctx.Err() == nil {
		if err := g.sampleWebsites(ctx); err != nil && ctx.Err() == nil {
			g.logger.Warn("website probe round failed", "err", err)
		}
		select {
		case <-ctx.Done():
			return
		case <-ticker.C:
		}
	}
}

func (g *Gateway) sampleWebsites(ctx context.Context) error {
	startedAt := time.Now().UTC()
	var plan uptime.Plan
	if err := g.websiteProbeIPC(ctx, http.MethodGet, uptime.PlanPath, nil, &plan); err != nil {
		return err
	}
	if len(plan.Targets) == 0 || len(plan.Nodes) == 0 {
		return nil
	}
	payload, err := json.Marshal(plan.Targets)
	if err != nil {
		return err
	}
	report := uptime.Report{
		StartedAt: startedAt,
		Results:   make(map[string]map[int64]uptime.Probe),
	}

	for _, target := range plan.Targets {
		report.TargetIDs = append(report.TargetIDs, target.ID)
	}

	round, cancel := context.WithTimeout(ctx, uptime.BatchTimeout)
	defer cancel()
	var workers sync.WaitGroup
	var mu sync.Mutex
	for _, node := range plan.Nodes {
		workers.Go(func() {
			var results map[int64]uptime.Probe
			if node.ID == "local" {
				results = uptime.CheckBatch(round, plan.Targets)
			} else {
				results = g.tunnelHub.ProbeWebsites(round, node.ID, payload)
			}
			if len(results) > 0 {
				mu.Lock()
				report.Results[node.ID] = results
				mu.Unlock()
			}
		})
	}
	workers.Wait()
	return g.websiteProbeIPC(ctx, http.MethodPost, uptime.ReportPath, report, nil)
}

func (g *Gateway) websiteProbeIPC(ctx context.Context, method, path string, input, output any) error {
	var body io.Reader
	if input != nil {
		payload, err := json.Marshal(input)
		if err != nil {
			return err
		}
		body = bytes.NewReader(payload)
	}
	req, err := http.NewRequestWithContext(ctx, method, "http://core"+path, body)
	if err != nil {
		return err
	}
	req.Header.Set(ipc.HeaderPeerRole, "gateway")
	resp, err := g.coreHTTP.Do(req)
	if err != nil {
		return err
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK && resp.StatusCode != http.StatusNoContent {
		return fmt.Errorf("%s returned HTTP %d", path, resp.StatusCode)
	}
	if output == nil {
		return nil
	}
	return json.NewDecoder(io.LimitReader(resp.Body, 8<<20)).Decode(output)
}
