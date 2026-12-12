package node

import (
	"bytes"
	"context"
	"encoding/json"
	"io"
	"net/http"

	"github.com/NotPeppa/ZeroPanel/internal/uptime"
)

func (h *TunnelHub) ProbeWebsites(ctx context.Context, nodeID string, payload []byte) map[int64]uptime.Probe {
	h.mu.RLock()
	tunnel := h.sessions[nodeID]
	h.mu.RUnlock()
	if tunnel == nil || tunnel.session.IsClosed() {
		return nil
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, "http://agent-tunnel"+uptime.AgentPath, bytes.NewReader(payload))
	if err != nil {
		return nil
	}
	req.Header.Set("Content-Type", "application/json")
	// Reuse the tunnel transport but use the round deadline instead of the telemetry timeout.
	client := http.Client{Transport: tunnel.agentHTTP.Transport, CheckRedirect: rejectTunnelRedirect}
	res, err := client.Do(req)
	if err != nil {
		return nil
	}
	defer res.Body.Close()
	if res.StatusCode != http.StatusOK {
		return nil
	}
	var results map[int64]uptime.Probe
	if err := json.NewDecoder(io.LimitReader(res.Body, 32<<10)).Decode(&results); err != nil {
		return nil
	}
	return results
}

func withWebsiteProbes(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Method != http.MethodPost || r.URL.Path != uptime.AgentPath {
			next.ServeHTTP(w, r)
			return
		}
		var targets []uptime.Target
		if err := json.NewDecoder(http.MaxBytesReader(w, r.Body, 128<<10)).Decode(&targets); err != nil ||
			len(targets) == 0 || len(targets) > uptime.MaxTargets {
			w.WriteHeader(http.StatusBadRequest)
			return
		}
		ctx, cancel := context.WithTimeout(r.Context(), uptime.BatchTimeout)
		defer cancel()
		results := uptime.CheckBatch(ctx, targets)
		w.Header().Set("Content-Type", "application/json")
		_ = json.NewEncoder(w).Encode(results)
	})
}
