package process

import (
	"context"
	"encoding/json"
	"fmt"
	"net/http"
	"os"
	"sort"
	"strconv"
	"strings"
	"syscall"

	gnet "github.com/shirou/gopsutil/v4/net"
	gproc "github.com/shirou/gopsutil/v4/process"

	"github.com/NotPeppa/ZeroPanel/internal/ipc"
	"github.com/NotPeppa/ZeroPanel/internal/store"
	"github.com/NotPeppa/ZeroPanel/internal/system"
)

type Module struct {
	store *store.Store
}

func New(st *store.Store) *Module {
	return &Module{store: st}
}

func (m *Module) ID() string                                { return "process" }
func (m *Module) Name() string                              { return "进程与端口" }
func (m *Module) Available(p system.Platform) (bool, string) { return true, "" }
func (m *Module) Start(ctx context.Context) error           { return nil }
func (m *Module) Stop(ctx context.Context) error            { return nil }

func (m *Module) Register(mux *http.ServeMux) {
	mux.HandleFunc("GET /api/v1/nodes/{node}/processes", m.handleListProcesses)
	mux.HandleFunc("POST /api/v1/nodes/{node}/processes/{pid}/kill", m.handleKillProcess)
	mux.HandleFunc("GET /api/v1/nodes/{node}/ports", m.handleListPorts)
}

type ProcessItem struct {
	PID         int32    `json:"pid"`
	PPID        int32    `json:"ppid"`
	Name        string   `json:"name"`
	Username    string   `json:"username"`
	Status      string   `json:"status"`
	CPUPercent  float64  `json:"cpu_percent"`
	MemRSS      uint64   `json:"mem_rss"`
	MemPercent  float32  `json:"mem_percent"`
	Cmdline     string   `json:"cmdline"`
	ListenPorts []uint32 `json:"listen_ports"`
}

type PortItem struct {
	Proto       string `json:"proto"`
	LocalIP     string `json:"local_ip"`
	Port        uint32 `json:"port"`
	Status      string `json:"status"`
	PID         int32  `json:"pid"`
	ProcessName string `json:"process_name"`
}

func (m *Module) handleListProcesses(w http.ResponseWriter, r *http.Request) {
	ctx := r.Context()
	q := r.URL.Query()
	search := strings.ToLower(strings.TrimSpace(q.Get("search")))
	sortBy := strings.ToLower(strings.TrimSpace(q.Get("sort")))
	limit, _ := strconv.Atoi(q.Get("limit"))
	if limit <= 0 || limit > 500 {
		limit = 150
	}

	// Build PID -> listening ports map
	portsByPID := make(map[int32][]uint32)
	if conns, err := gnet.ConnectionsWithContext(ctx, "inet"); err == nil {
		seen := make(map[string]bool)
		for _, c := range conns {
			isListen := c.Status == "LISTEN" || (c.Type == syscall.SOCK_DGRAM && c.Laddr.Port > 0 && c.Raddr.Port == 0)
			if !isListen || c.Pid <= 0 || c.Laddr.Port == 0 {
				continue
			}
			key := fmt.Sprintf("%d:%d", c.Pid, c.Laddr.Port)
			if !seen[key] {
				seen[key] = true
				portsByPID[c.Pid] = append(portsByPID[c.Pid], c.Laddr.Port)
			}
		}
	}

	procs, err := gproc.ProcessesWithContext(ctx)
	if err != nil {
		writeErr(w, http.StatusInternalServerError, "PROC_LIST_FAILED", err.Error())
		return
	}

	items := make([]ProcessItem, 0, len(procs))
	for _, p := range procs {
		name, _ := p.NameWithContext(ctx)
		if name == "" {
			continue
		}
		user, _ := p.UsernameWithContext(ctx)
		cmdline, _ := p.CmdlineWithContext(ctx)
		if len(cmdline) > 240 {
			cmdline = cmdline[:240] + "..."
		}
		ports := portsByPID[p.Pid]
		sort.Slice(ports, func(i, j int) bool { return ports[i] < ports[j] })

		if search != "" {
			matched := strings.Contains(strings.ToLower(name), search) ||
				strings.Contains(strings.ToLower(user), search) ||
				strings.Contains(strings.ToLower(cmdline), search) ||
				strings.Contains(strconv.Itoa(int(p.Pid)), search)
			if !matched {
				for _, pt := range ports {
					if strconv.Itoa(int(pt)) == search {
						matched = true
						break
					}
				}
			}
			if !matched {
				continue
			}
		}

		ppid, _ := p.PpidWithContext(ctx)
		statuses, _ := p.StatusWithContext(ctx)
		statusStr := ""
		if len(statuses) > 0 {
			statusStr = statuses[0]
		}
		cpuPct, _ := p.CPUPercentWithContext(ctx)
		var rss uint64
		if mi, err := p.MemoryInfoWithContext(ctx); err == nil && mi != nil {
			rss = mi.RSS
		}
		memPct, _ := p.MemoryPercentWithContext(ctx)
		if ports == nil {
			ports = []uint32{}
		}

		items = append(items, ProcessItem{
			PID:         p.Pid,
			PPID:        ppid,
			Name:        name,
			Username:    user,
			Status:      statusStr,
			CPUPercent:  cpuPct,
			MemRSS:      rss,
			MemPercent:  memPct,
			Cmdline:     cmdline,
			ListenPorts: ports,
		})
	}

	switch sortBy {
	case "mem":
		sort.Slice(items, func(i, j int) bool { return items[i].MemRSS > items[j].MemRSS })
	case "pid":
		sort.Slice(items, func(i, j int) bool { return items[i].PID < items[j].PID })
	default:
		sort.Slice(items, func(i, j int) bool {
			if items[i].CPUPercent != items[j].CPUPercent {
				return items[i].CPUPercent > items[j].CPUPercent
			}
			return items[i].MemRSS > items[j].MemRSS
		})
	}

	total := len(items)
	if len(items) > limit {
		items = items[:limit]
	}
	writeJSON(w, http.StatusOK, map[string]any{
		"items": items,
		"total": total,
	})
}

func (m *Module) handleListPorts(w http.ResponseWriter, r *http.Request) {
	ctx := r.Context()
	conns, err := gnet.ConnectionsWithContext(ctx, "inet")
	if err != nil {
		writeErr(w, http.StatusInternalServerError, "PORT_LIST_FAILED", err.Error())
		return
	}

	procNameCache := make(map[int32]string)
	seen := make(map[string]bool)
	var items []PortItem

	for _, c := range conns {
		proto := "tcp"
		if c.Type == syscall.SOCK_DGRAM {
			proto = "udp"
		}
		isListen := c.Status == "LISTEN" || (proto == "udp" && c.Laddr.Port > 0 && c.Raddr.Port == 0)
		if !isListen || c.Laddr.Port == 0 {
			continue
		}
		dedupKey := fmt.Sprintf("%s|%s|%d|%d", proto, c.Laddr.IP, c.Laddr.Port, c.Pid)
		if seen[dedupKey] {
			continue
		}
		seen[dedupKey] = true

		pname := ""
		if c.Pid > 0 {
			if cached, ok := procNameCache[c.Pid]; ok {
				pname = cached
			} else if p, err := gproc.NewProcess(c.Pid); err == nil {
				pname, _ = p.NameWithContext(ctx)
				procNameCache[c.Pid] = pname
			}
		}

		st := c.Status
		if st == "" && proto == "udp" {
			st = "UNCONN"
		}
		items = append(items, PortItem{
			Proto:       proto,
			LocalIP:     c.Laddr.IP,
			Port:        c.Laddr.Port,
			Status:      st,
			PID:         c.Pid,
			ProcessName: pname,
		})
	}

	sort.Slice(items, func(i, j int) bool {
		if items[i].Port != items[j].Port {
			return items[i].Port < items[j].Port
		}
		return items[i].Proto < items[j].Proto
	})
	if items == nil {
		items = []PortItem{}
	}
	writeJSON(w, http.StatusOK, map[string]any{"items": items})
}

func (m *Module) handleKillProcess(w http.ResponseWriter, r *http.Request) {
	pid64, err := strconv.ParseInt(r.PathValue("pid"), 10, 32)
	if err != nil || pid64 <= 1 {
		writeErr(w, http.StatusBadRequest, "INVALID_PID", "禁止结束 PID 1 或无效进程")
		return
	}
	pid := int(pid64)
	if pid == os.Getpid() {
		writeErr(w, http.StatusForbidden, "SELF_PROTECTED", "禁止通过进程管理器结束 ZeroPanel Core 自身进程")
		return
	}

	var req struct {
		Signal string `json:"signal"` // "TERM" | "KILL"
	}
	_ = json.NewDecoder(r.Body).Decode(&req)

	sig := syscall.SIGTERM
	sigName := "SIGTERM"
	if strings.EqualFold(strings.TrimSpace(req.Signal), "KILL") {
		sig = syscall.SIGKILL
		sigName = "SIGKILL"
	}

	proc, err := os.FindProcess(pid)
	if err != nil {
		writeErr(w, http.StatusNotFound, "PROC_NOT_FOUND", err.Error())
		return
	}
	if err := proc.Signal(sig); err != nil {
		writeErr(w, http.StatusBadRequest, "SIGNAL_FAILED", err.Error())
		return
	}

	if m.store != nil {
		actor, ip := "admin", "127.0.0.1"
		if claims, ok := ipc.ClaimsFromContext(r.Context()); ok {
			actor = claims.Username
			ip = claims.ClientIP
		}
		_ = m.store.WriteAudit(r.Context(), actor, ip, "process.kill", strconv.Itoa(pid), "success", "signal="+sigName)
	}
	writeJSON(w, http.StatusOK, map[string]any{"killed": true, "pid": pid, "signal": sigName})
}

func writeJSON(w http.ResponseWriter, status int, payload any) {
	w.Header().Set("Content-Type", "application/json; charset=utf-8")
	w.WriteHeader(status)
	_ = json.NewEncoder(w).Encode(payload)
}

func writeErr(w http.ResponseWriter, status int, code, message string) {
	writeJSON(w, status, map[string]any{
		"error": map[string]any{
			"code":    code,
			"message": message,
			"detail":  map[string]any{},
		},
	})
}
