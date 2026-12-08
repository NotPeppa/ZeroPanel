package overview

import (
	"context"
	"encoding/json"
	"net/http"
	"os"
	"runtime"
	"strings"
	"sync"
	"time"

	"github.com/coder/websocket"
	"github.com/shirou/gopsutil/v4/cpu"
	"github.com/shirou/gopsutil/v4/disk"
	"github.com/shirou/gopsutil/v4/host"
	"github.com/shirou/gopsutil/v4/load"
	"github.com/shirou/gopsutil/v4/mem"
	gnet "github.com/shirou/gopsutil/v4/net"

	"github.com/NotPeppa/ZeroPanel/internal/config"
	"github.com/NotPeppa/ZeroPanel/internal/store"
	"github.com/NotPeppa/ZeroPanel/internal/system"
	"github.com/NotPeppa/ZeroPanel/internal/version"
)

const MetricsRetention = 30 * 24 * time.Hour

type Module struct {
	plat      system.Platform
	cfg       *config.Config
	store     *store.Store
	startedAt time.Time
	gwPIDFunc func() int

	netMu      sync.Mutex
	lastRx     uint64
	lastTx     uint64
	lastTime   time.Time
	lastRxRate uint64
	lastTxRate uint64

	minNetMu    sync.Mutex
	minLastRx   uint64
	minLastTx   uint64
	minLastTime time.Time

	subMu       sync.Mutex
	subscribers map[chan OverviewResponse]struct{}
	liveCancel  context.CancelFunc

	bgCancel       context.CancelFunc
	bgDone         chan struct{}
	sampleObserver func(ctx context.Context, snap OverviewResponse)
}

func (m *Module) SetSampleObserver(fn func(ctx context.Context, snap OverviewResponse)) {
	m.sampleObserver = fn
}

func New(plat system.Platform, cfg *config.Config, st *store.Store, startedAt time.Time, gwPIDFunc func() int) *Module {
	return &Module{
		plat:        plat,
		cfg:         cfg,
		store:       st,
		startedAt:   startedAt,
		gwPIDFunc:   gwPIDFunc,
		subscribers: make(map[chan OverviewResponse]struct{}),
	}
}

func (m *Module) ID() string   { return "monitor" }
func (m *Module) Name() string { return "系统概览与监控" }
func (m *Module) Available(p system.Platform) (bool, string) {
	return true, ""
}

// Start launches the low-overhead 1-minute background metrics aggregator (§9: retained 30 days).
func (m *Module) Start(ctx context.Context) error {
	if m.store == nil {
		return nil
	}
	bgCtx, cancel := context.WithCancel(ctx)
	m.bgCancel = cancel
	m.bgDone = make(chan struct{})

	go func() {
		defer close(m.bgDone)
		m.recordMinuteSample(bgCtx)
		ticker := time.NewTicker(time.Minute)
		defer ticker.Stop()
		for {
			select {
			case <-bgCtx.Done():
				return
			case <-ticker.C:
				m.recordMinuteSample(bgCtx)
			}
		}
	}()
	return nil
}

func (m *Module) Stop(ctx context.Context) error {
	if m.bgCancel != nil {
		m.bgCancel()
		if m.bgDone != nil {
			<-m.bgDone
		}
	}
	m.subMu.Lock()
	if m.liveCancel != nil {
		m.liveCancel()
		m.liveCancel = nil
	}
	m.subMu.Unlock()
	return nil
}

func (m *Module) Register(mux *http.ServeMux) {
	mux.HandleFunc("GET /api/v1/nodes/{node}/overview", m.handleOverview)
	mux.HandleFunc("GET /api/v1/nodes/{node}/monitor/history", m.handleHistory)
	mux.HandleFunc("GET /api/v1/nodes/{node}/ws/monitor", m.handleWSMonitor)
}

type OverviewResponse struct {
	NodeID      string       `json:"node_id"`
	Hostname    string       `json:"hostname"`
	DisplayName string       `json:"display_name"`
	OS          string       `json:"os"`
	Kernel      string       `json:"kernel"`
	Arch        string       `json:"arch"`
	InitSystem  string       `json:"init_system"`
	UptimeSec   uint64       `json:"uptime_sec"`
	CPUCores    int          `json:"cpu_cores"`
	CPUPercent  float64      `json:"cpu_percent"`
	Load1       float64      `json:"load1"`
	Load5       float64      `json:"load5"`
	Load15      float64      `json:"load15"`
	MemTotal    uint64       `json:"mem_total"`
	MemUsed     uint64       `json:"mem_used"`
	MemPercent  float64      `json:"mem_percent"`
	SwapTotal   uint64       `json:"swap_total"`
	SwapUsed    uint64       `json:"swap_used"`
	SwapPercent float64      `json:"swap_percent"`
	DiskTotal   uint64       `json:"disk_total"`
	DiskUsed    uint64       `json:"disk_used"`
	DiskPercent float64      `json:"disk_percent"`
	NetRxBps    uint64       `json:"net_rx_bps"`
	NetTxBps    uint64       `json:"net_tx_bps"`
	Panel       PanelRuntime `json:"panel"`
}

type PanelRuntime struct {
	Version    string `json:"version"`
	Role       string `json:"role"`
	SafeMode   bool   `json:"safe_mode"`
	TLSMode    string `json:"tls_mode"`
	CorePID    int    `json:"core_pid"`
	GatewayPID int    `json:"gateway_pid"`
	CoreHeapKB uint64 `json:"core_heap_kb"`
	CoreSysKB  uint64 `json:"core_sys_kb"`
	UptimeSec  int64  `json:"uptime_sec"`
}

func (m *Module) sampleSnapshot(ctx context.Context, nodeID string) OverviewResponse {
	if nodeID == "" {
		nodeID = "local"
	}
	osInfo := m.plat.Info()
	hostname, _ := os.Hostname()
	var kernel string
	var hostUptime uint64
	if hi, err := host.InfoWithContext(ctx); err == nil && hi != nil {
		if hi.Hostname != "" {
			hostname = hi.Hostname
		}
		kernel = hi.KernelVersion
		hostUptime = hi.Uptime
	}

	var cpuPct float64
	if pcts, err := cpu.PercentWithContext(ctx, 100*time.Millisecond, false); err == nil && len(pcts) > 0 {
		cpuPct = pcts[0]
	}

	var l1, l5, l15 float64
	if avg, err := load.AvgWithContext(ctx); err == nil && avg != nil {
		l1, l5, l15 = avg.Load1, avg.Load5, avg.Load15
	}

	var memTotal, memUsed uint64
	var memPct float64
	if vm, err := mem.VirtualMemoryWithContext(ctx); err == nil && vm != nil {
		memTotal = vm.Total
		memUsed = vm.Used
		memPct = vm.UsedPercent
	}

	var swapTotal, swapUsed uint64
	var swapPct float64
	if sm, err := mem.SwapMemoryWithContext(ctx); err == nil && sm != nil {
		swapTotal = sm.Total
		swapUsed = sm.Used
		swapPct = sm.UsedPercent
	}

	var diskTotal, diskUsed uint64
	var diskPct float64
	if du, err := disk.UsageWithContext(ctx, "/"); err == nil && du != nil {
		diskTotal = du.Total
		diskUsed = du.Used
		diskPct = du.UsedPercent
	}

	rxBps, txBps := m.sampleNetRates(ctx)

	var ms runtime.MemStats
	runtime.ReadMemStats(&ms)
	gwPID := 0
	if m.gwPIDFunc != nil {
		gwPID = m.gwPIDFunc()
	}

	displayName := hostname
	if m.store != nil {
		if alias, err := m.store.GetSetting(ctx, "local_node_alias"); err == nil && strings.TrimSpace(alias) != "" {
			displayName = strings.TrimSpace(alias)
		}
	}

	return OverviewResponse{
		NodeID:      nodeID,
		Hostname:    hostname,
		DisplayName: displayName,
		OS:          osInfo.Summary(),
		Kernel:      kernel,
		Arch:        osInfo.Arch,
		InitSystem:  osInfo.InitSystem,
		UptimeSec:   hostUptime,
		CPUCores:    runtime.NumCPU(),
		CPUPercent:  cpuPct,
		Load1:       l1,
		Load5:       l5,
		Load15:      l15,
		MemTotal:    memTotal,
		MemUsed:     memUsed,
		MemPercent:  memPct,
		SwapTotal:   swapTotal,
		SwapUsed:    swapUsed,
		SwapPercent: swapPct,
		DiskTotal:   diskTotal,
		DiskUsed:    diskUsed,
		DiskPercent: diskPct,
		NetRxBps:    rxBps,
		NetTxBps:    txBps,
		Panel: PanelRuntime{
			Version:    version.Short(),
			Role:       m.cfg.Node.Role,
			SafeMode:   m.cfg.Node.SafeMode,
			TLSMode:    m.cfg.Server.TLSMode,
			CorePID:    os.Getpid(),
			GatewayPID: gwPID,
			CoreHeapKB: ms.HeapAlloc / 1024,
			CoreSysKB:  ms.Sys / 1024,
			UptimeSec:  int64(time.Since(m.startedAt).Seconds()),
		},
	}
}

func (m *Module) sampleNetRates(ctx context.Context) (rxBps, txBps uint64) {
	counters, err := gnet.IOCountersWithContext(ctx, false)
	if err != nil || len(counters) == 0 {
		return 0, 0
	}
	now := time.Now()
	rx := counters[0].BytesRecv
	tx := counters[0].BytesSent

	m.netMu.Lock()
	defer m.netMu.Unlock()
	if !m.lastTime.IsZero() {
		elapsed := now.Sub(m.lastTime).Seconds()
		if elapsed < 0.2 {
			return m.lastRxRate, m.lastTxRate
		}
		if rx >= m.lastRx {
			rxBps = uint64(float64(rx-m.lastRx) / elapsed)
		}
		if tx >= m.lastTx {
			txBps = uint64(float64(tx-m.lastTx) / elapsed)
		}
		m.lastRxRate = rxBps
		m.lastTxRate = txBps
	}
	m.lastRx = rx
	m.lastTx = tx
	m.lastTime = now
	return rxBps, txBps
}

func (m *Module) sampleMinuteNetRates(ctx context.Context) (rxBps, txBps uint64, ok bool) {
	counters, err := gnet.IOCountersWithContext(ctx, false)
	if err != nil || len(counters) == 0 {
		return 0, 0, false
	}
	now := time.Now()
	rx := counters[0].BytesRecv
	tx := counters[0].BytesSent

	m.minNetMu.Lock()
	defer m.minNetMu.Unlock()
	if !m.minLastTime.IsZero() {
		elapsed := now.Sub(m.minLastTime).Seconds()
		if elapsed >= 1.0 {
			if rx >= m.minLastRx {
				rxBps = uint64(float64(rx-m.minLastRx) / elapsed)
			}
			if tx >= m.minLastTx {
				txBps = uint64(float64(tx-m.minLastTx) / elapsed)
			}
			m.minLastRx = rx
			m.minLastTx = tx
			m.minLastTime = now
			return rxBps, txBps, true
		}
	}
	m.minLastRx = rx
	m.minLastTx = tx
	m.minLastTime = now
	return 0, 0, false
}

func (m *Module) recordMinuteSample(ctx context.Context) {
	if m.store == nil {
		return
	}
	snap := m.sampleSnapshot(ctx, "local")
	if minRx, minTx, ok := m.sampleMinuteNetRates(ctx); ok {
		snap.NetRxBps = minRx
		snap.NetTxBps = minTx
	}
	ts := (time.Now().Unix() / 60) * 60
	_ = m.store.InsertMetricAndPrune(ctx, store.MetricPoint{
		TS:          ts,
		CPUPercent:  snap.CPUPercent,
		Load1:       snap.Load1,
		MemUsed:     snap.MemUsed,
		MemTotal:    snap.MemTotal,
		MemPercent:  snap.MemPercent,
		DiskUsed:    snap.DiskUsed,
		DiskTotal:   snap.DiskTotal,
		DiskPercent: snap.DiskPercent,
		NetRxBps:    snap.NetRxBps,
		NetTxBps:    snap.NetTxBps,
	}, MetricsRetention)
	if m.sampleObserver != nil {
		m.sampleObserver(ctx, snap)
	}
}

func (m *Module) handleOverview(w http.ResponseWriter, r *http.Request) {
	resp := m.sampleSnapshot(r.Context(), r.PathValue("node"))
	w.Header().Set("Content-Type", "application/json; charset=utf-8")
	_ = json.NewEncoder(w).Encode(resp)
}

func (m *Module) handleHistory(w http.ResponseWriter, r *http.Request) {
	if m.store == nil {
		w.Header().Set("Content-Type", "application/json; charset=utf-8")
		_ = json.NewEncoder(w).Encode(map[string]any{"points": []store.MetricPoint{}})
		return
	}
	var span time.Duration
	switch r.URL.Query().Get("range") {
	case "6h":
		span = 6 * time.Hour
	case "24h":
		span = 24 * time.Hour
	case "7d":
		span = 7 * 24 * time.Hour
	case "30d":
		span = 30 * 24 * time.Hour
	default:
		span = time.Hour
	}
	since := time.Now().Add(-span).Unix()
	pts, err := m.store.QueryMetrics(r.Context(), since, 180)
	if err != nil {
		http.Error(w, err.Error(), http.StatusInternalServerError)
		return
	}
	if pts == nil {
		pts = []store.MetricPoint{}
	}
	w.Header().Set("Content-Type", "application/json; charset=utf-8")
	_ = json.NewEncoder(w).Encode(map[string]any{"points": pts})
}

// handleWSMonitor pushes live metrics every 5s ONLY while at least one page is subscribed (§1.2 & §9).
func (m *Module) handleWSMonitor(w http.ResponseWriter, r *http.Request) {
	conn, err := websocket.Accept(w, r, &websocket.AcceptOptions{
		InsecureSkipVerify: true, // Gateway already validated Origin header
	})
	if err != nil {
		return
	}
	defer conn.CloseNow()

	ctx := conn.CloseRead(r.Context())
	ch := make(chan OverviewResponse, 2)
	m.subscribe(ch)
	defer m.unsubscribe(ch)

	// Push initial snapshot immediately upon subscribe
	initial := m.sampleSnapshot(ctx, r.PathValue("node"))
	if raw, err := json.Marshal(initial); err == nil {
		writeCtx, cancel := context.WithTimeout(ctx, 5*time.Second)
		_ = conn.Write(writeCtx, websocket.MessageText, raw)
		cancel()
	}

	for {
		select {
		case <-ctx.Done():
			return
		case snap := <-ch:
			raw, err := json.Marshal(snap)
			if err != nil {
				continue
			}
			writeCtx, cancel := context.WithTimeout(ctx, 5*time.Second)
			err = conn.Write(writeCtx, websocket.MessageText, raw)
			cancel()
			if err != nil {
				return
			}
		}
	}
}

func (m *Module) subscribe(ch chan OverviewResponse) {
	m.subMu.Lock()
	defer m.subMu.Unlock()
	m.subscribers[ch] = struct{}{}
	if m.liveCancel == nil {
		liveCtx, cancel := context.WithCancel(context.Background())
		m.liveCancel = cancel
		go m.runOnDemandBroadcaster(liveCtx)
	}
}

func (m *Module) unsubscribe(ch chan OverviewResponse) {
	m.subMu.Lock()
	defer m.subMu.Unlock()
	delete(m.subscribers, ch)
	if len(m.subscribers) == 0 && m.liveCancel != nil {
		m.liveCancel()
		m.liveCancel = nil
	}
}

func (m *Module) runOnDemandBroadcaster(ctx context.Context) {
	ticker := time.NewTicker(5 * time.Second)
	defer ticker.Stop()
	for {
		select {
		case <-ctx.Done():
			return
		case <-ticker.C:
			snap := m.sampleSnapshot(ctx, "local")
			m.subMu.Lock()
			for ch := range m.subscribers {
				select {
				case ch <- snap:
				default:
				}
			}
			m.subMu.Unlock()
		}
	}
}
