package server

import (
	"bytes"
	"encoding/json"
	"io"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"path/filepath"
	"testing"
	"time"

	"github.com/NotPeppa/ZeroPanel/internal/config"
	"github.com/NotPeppa/ZeroPanel/internal/ipc"
	"github.com/NotPeppa/ZeroPanel/internal/store"
	"github.com/NotPeppa/ZeroPanel/internal/uptime"
)

func TestWebsiteMonitorMajorityAndRecovery(t *testing.T) {
	ctx := t.Context()
	db, err := store.Open(filepath.Join(t.TempDir(), "panel.db"))
	if err != nil {
		t.Fatal(err)
	}
	defer db.Close()
	cfg, err := config.Default()
	if err != nil {
		t.Fatal(err)
	}
	cfg.Paths.DataDir = t.TempDir()
	cfg.Node.Role = "master"
	for _, id := range []string{"a", "b", "c"} {
		if err := db.UpsertNode(ctx, &store.NodeRecord{ID: id, CertSerial: id}); err != nil {
			t.Fatal(err)
		}
	}
	if err := db.CreateWebsiteMonitor(ctx, "example", "https://example.com/"); err != nil {
		t.Fatal(err)
	}
	server := NewCoreServer(Options{
		Config:     cfg,
		Store:      db,
		Logger:     slog.New(slog.NewTextHandler(io.Discard, nil)),
		GatewayUID: uint32(os.Geteuid()),
	})
	planRequest := httptest.NewRequest(http.MethodGet, uptime.PlanPath, nil)
	planRequest = planRequest.WithContext(ipc.WithPeerCred(ctx, ipc.PeerCred{UID: uint32(os.Geteuid()), Valid: true}))
	planRequest.Header.Set(ipc.HeaderPeerRole, "gateway")
	planResponse := httptest.NewRecorder()
	server.HTTPServer().Handler.ServeHTTP(planResponse, planRequest)
	var plan uptime.Plan
	if planResponse.Code != http.StatusOK || json.Unmarshal(planResponse.Body.Bytes(), &plan) != nil ||
		len(plan.Targets) != 1 || len(plan.Nodes) != 4 {
		t.Fatalf("expected local and three enrolled agents, got %d %s", planResponse.Code, planResponse.Body)
	}
	id := plan.Targets[0].ID

	start := time.Now().Add(-time.Minute)
	step := 0
	checkRound := func(results map[string]uptime.Probe, failed, unknown, notifications int, alerting bool) {
		t.Helper()
		step++
		report := uptime.Report{
			StartedAt: start.Add(time.Duration(step) * time.Second),
			TargetIDs: []int64{id},
			Results:   make(map[string]map[int64]uptime.Probe),
		}
		for node, probe := range results {
			report.Results[node] = map[int64]uptime.Probe{id: probe}
		}
		payload, err := json.Marshal(report)
		if err != nil {
			t.Fatal(err)
		}
		req := httptest.NewRequest(http.MethodPost, uptime.ReportPath, bytes.NewReader(payload))
		req = req.WithContext(planRequest.Context())
		req.Header.Set(ipc.HeaderPeerRole, "gateway")
		res := httptest.NewRecorder()
		server.HTTPServer().Handler.ServeHTTP(res, req)
		if res.Code != http.StatusNoContent {
			t.Fatalf("report returned %d", res.Code)
		}
		server.evaluateWebsiteMonitorAlerts(ctx)
		items, err := db.ListWebsiteMonitors(ctx)
		if err != nil {
			t.Fatal(err)
		}
		item := items[0]
		if len(item.Snapshot.Nodes) != 4 || item.Snapshot.Failed != failed || item.Snapshot.Unknown != unknown || item.Alerting != alerting {
			t.Fatalf("unexpected monitor state %+v", item)
		}
		if len(item.History) != step {
			t.Fatalf("expected %d rounds in history, got %d", step, len(item.History))
		}
		sample := item.History[step-1]
		if sample.Failed != failed || sample.Unknown != unknown || sample.Succeeded != 4-failed-unknown {
			t.Fatalf("unexpected request counts %+v", sample)
		}
		_, total, err := db.ListNotifications(ctx, "website", false, 1, 20)
		if err != nil || total != notifications {
			t.Fatalf("expected %d notifications, got %d (%v)", notifications, total, err)
		}
	}
	ok := uptime.Probe{Status: "ok", Code: 200}
	fail := uptime.Probe{Status: "failed", Code: 502}
	checkRound(map[string]uptime.Probe{"local": fail, "a": fail, "b": ok}, 2, 1, 0, false)
	blocked := uptime.Probe{Status: "failed", Reason: "non_public"}
	checkRound(map[string]uptime.Probe{"local": fail, "a": fail, "b": blocked, "c": ok}, 2, 1, 0, false)
	checkRound(map[string]uptime.Probe{"local": fail, "a": fail, "b": fail}, 3, 1, 1, true)
	checkRound(map[string]uptime.Probe{"local": fail, "a": fail, "c": fail}, 3, 1, 1, true)
	checkRound(map[string]uptime.Probe{"local": fail, "a": fail, "b": ok}, 2, 1, 1, true)
	checkRound(map[string]uptime.Probe{"local": fail, "a": ok, "b": ok}, 1, 1, 2, false)

	checkRound(map[string]uptime.Probe{"local": fail, "a": fail, "b": fail}, 3, 1, 3, true)
	update := func(body string, wantStatus int) {
		t.Helper()
		req := httptest.NewRequest(http.MethodPut, "/api/v1/website-monitors/1", bytes.NewBufferString(body))
		req.SetPathValue("id", "1")
		req = req.WithContext(ipc.WithClaims(ctx, &ipc.IdentityClaims{Username: "test"}))
		res := httptest.NewRecorder()
		server.handleSaveWebsiteMonitor(res, req)
		if res.Code != wantStatus {
			t.Fatalf("update: got %d, want %d, body %s", res.Code, wantStatus, res.Body)
		}
	}
	if err := db.CreateWebsiteMonitor(ctx, "other", "http://other/"); err != nil {
		t.Fatal(err)
	}
	update(`{"name":"renamed","url":"http://other/"}`, http.StatusConflict)
	update(`{"name":"renamed","url":"https://example.com/"}`, http.StatusOK)
	items, err := db.ListWebsiteMonitors(ctx)
	if err != nil {
		t.Fatal(err)
	}
	before := items[0]
	if before.Name != "renamed" || before.Snapshot.Failed != 3 || !before.Alerting || len(before.History) != step {
		t.Fatalf("rename should preserve monitoring state: %+v", before)
	}
	readRound := func(checkedAt time.Time, wantStatus int) uptime.Snapshot {
		t.Helper()
		req := httptest.NewRequest(http.MethodGet, "/api/v1/website-monitors/1/round?checked_at="+url.QueryEscape(checkedAt.Format(time.RFC3339Nano)), nil)
		req.SetPathValue("id", "1")
		res := httptest.NewRecorder()
		server.handleGetWebsiteMonitorRound(res, req)
		if res.Code != wantStatus {
			t.Fatalf("read round returned %d, want %d: %s", res.Code, wantStatus, res.Body)
		}
		var snapshot uptime.Snapshot
		if wantStatus == http.StatusOK && json.Unmarshal(res.Body.Bytes(), &snapshot) != nil {
			t.Fatalf("invalid round response: %s", res.Body)
		}
		return snapshot
	}
	firstRound := before.History[0].CheckedAt
	historical := readRound(firstRound, http.StatusOK)
	if !historical.CheckedAt.Equal(firstRound) || historical.Failed != 2 || historical.Unknown != 1 || len(historical.Nodes) != 4 {
		t.Fatalf("expected the selected round, got %+v", historical)
	}
	if _, err := db.DB().ExecContext(ctx, "DELETE FROM website_monitor_round_nodes WHERE monitor_id = ? AND checked_at = ?",
		id, firstRound.Format(time.RFC3339Nano)); err != nil {
		t.Fatal(err)
	}
	if historical := readRound(firstRound, http.StatusOK); historical.Nodes != nil {
		t.Fatalf("summary-only round unexpectedly had node results: %+v", historical)
	}

	oldRound := time.Now().Add(-time.Millisecond)
	update(`{"name":"renamed","url":"http://intranet/health"}`, http.StatusOK)
	if err := db.SaveWebsiteMonitorSnapshot(ctx, id, oldRound, before.Snapshot); err != nil {
		t.Fatal(err)
	}
	if err := db.SetWebsiteMonitorAlerting(ctx, before.Target, true); err != nil {
		t.Fatal(err)
	}
	items, err = db.ListWebsiteMonitors(ctx)
	if err != nil {
		t.Fatal(err)
	}
	if item := items[0]; item.ID != id || item.URL != "http://intranet/health" ||
		item.Snapshot.Verdict() != "pending" || item.Alerting || len(item.History) != 0 {
		t.Fatalf("changed URL should wait for its own probe results: %+v", item)
	}
	readRound(firstRound, http.StatusNotFound)

	newStart := time.Now().Add(time.Second).Truncate(time.Millisecond)
	snapshot := before.Snapshot
	for i := 0; i <= store.WebsiteMonitorHistorySize; i++ {
		snapshot.CheckedAt = newStart.Add(time.Duration(i) * time.Second)
		if err := db.SaveWebsiteMonitorSnapshot(ctx, id, snapshot.CheckedAt, snapshot); err != nil {
			t.Fatal(err)
		}
	}
	if err := db.SaveWebsiteMonitorSnapshot(ctx, id, snapshot.CheckedAt, snapshot); err != nil {
		t.Fatal(err)
	}
	items, err = db.ListWebsiteMonitors(ctx)
	if err != nil {
		t.Fatal(err)
	}
	history := items[0].History
	if len(history) != store.WebsiteMonitorHistorySize ||
		!history[0].CheckedAt.Equal(newStart.Add(time.Second)) ||
		!history[len(history)-1].CheckedAt.Equal(snapshot.CheckedAt) {
		t.Fatalf("history should retain the newest unique rounds: %+v", history)
	}
	var nodeRounds int
	if err := db.DB().QueryRowContext(ctx, "SELECT COUNT(*) FROM website_monitor_round_nodes WHERE monitor_id = ?", id).Scan(&nodeRounds); err != nil {
		t.Fatal(err)
	}
	if nodeRounds != len(history) {
		t.Fatalf("expected %d retained round details, got %d", len(history), nodeRounds)
	}
	readRound(newStart, http.StatusNotFound)
}
