package terminal

import (
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"os"
	osexec "os/exec"
	"path/filepath"
	"strconv"
	"strings"
	"sync/atomic"
	"syscall"
	"time"

	"github.com/coder/websocket"
	"github.com/creack/pty"

	"github.com/NotPeppa/ZeroPanel/internal/auth"
	"github.com/NotPeppa/ZeroPanel/internal/config"
	"github.com/NotPeppa/ZeroPanel/internal/ipc"
	"github.com/NotPeppa/ZeroPanel/internal/store"
	"github.com/NotPeppa/ZeroPanel/internal/system"
)

const DefaultIdleTimeout = 30 * time.Minute

type Module struct {
	cfg         *config.Config
	store       *store.Store
	auth        *auth.Service
	idleTimeout time.Duration
}

func New(cfg *config.Config, st *store.Store, authSvc *auth.Service, idleTimeout time.Duration) *Module {
	if idleTimeout <= 0 {
		idleTimeout = DefaultIdleTimeout
	}
	return &Module{
		cfg:         cfg,
		store:       st,
		auth:        authSvc,
		idleTimeout: idleTimeout,
	}
}

func (m *Module) ID() string                                { return "terminal" }
func (m *Module) Name() string                              { return "网页终端" }
func (m *Module) Available(p system.Platform) (bool, string) { return true, "" }
func (m *Module) Start(ctx context.Context) error           { return nil }
func (m *Module) Stop(ctx context.Context) error            { return nil }

func (m *Module) Register(mux *http.ServeMux) {
	mux.HandleFunc("POST /api/v1/nodes/{node}/terminal/prepare", m.handlePrepare)
	mux.HandleFunc("GET /api/v1/nodes/{node}/ws/terminal", m.handleWSTerminal)
}

// handlePrepare verifies 10m step-up secondary verification before opening a WebSocket terminal (§5.2 Rule 5).
func (m *Module) handlePrepare(w http.ResponseWriter, r *http.Request) {
	claims, ok := ipc.ClaimsFromContext(r.Context())
	if !ok || claims.IsRestrictedAPIKey() || (!claims.Reverified && !m.auth.IsSessionRecentlyReverified(r.Context(), claims.SessionID, time.Now())) {
		w.Header().Set("Content-Type", "application/json; charset=utf-8")
		w.WriteHeader(http.StatusForbidden)
		_ = json.NewEncoder(w).Encode(map[string]any{
			"error": map[string]any{
				"code":    "REVERIFY_REQUIRED",
				"message": "开启网页终端需要先完成二次验证",
				"detail":  map[string]any{},
			},
		})
		return
	}
	shell := detectShell()
	w.Header().Set("Content-Type", "application/json; charset=utf-8")
	_ = json.NewEncoder(w).Encode(map[string]any{
		"ready": true,
		"shell": shell,
	})
}

type clientMsg struct {
	Type string `json:"type"` // "input" | "resize" | "ping"
	Data string `json:"data,omitempty"`
	Cols uint16 `json:"cols,omitempty"`
	Rows uint16 `json:"rows,omitempty"`
}

func (m *Module) handleWSTerminal(w http.ResponseWriter, r *http.Request) {
	claims, ok := ipc.ClaimsFromContext(r.Context())
	if !ok || claims.IsRestrictedAPIKey() || (!claims.Reverified && !m.auth.IsSessionRecentlyReverified(r.Context(), claims.SessionID, time.Now())) {
		http.Error(w, "REVERIFY_REQUIRED", http.StatusForbidden)
		return
	}

	q := r.URL.Query()
	cols := parseDim(q.Get("cols"), 100, 20, 500)
	rows := parseDim(q.Get("rows"), 30, 5, 250)
	cwd := strings.TrimSpace(q.Get("cwd"))
	record := q.Get("record") == "1" || q.Get("record") == "true"
	if !record && m.store != nil {
		if v, err := m.store.GetSetting(r.Context(), "terminal_record"); err == nil && v == "true" {
			record = true
		}
	}

	conn, err := websocket.Accept(w, r, &websocket.AcceptOptions{
		InsecureSkipVerify: true, // Gateway already validated Origin
	})
	if err != nil {
		return
	}
	defer conn.CloseNow()

	shell := detectShell()
	cmd := osexec.Command(shell)
	if cwd != "" {
		if st, err := os.Stat(cwd); err == nil && st.IsDir() {
			cmd.Dir = cwd
		}
	}
	if cmd.Dir == "" {
		if home, err := os.UserHomeDir(); err == nil && home != "" {
			cmd.Dir = home
		}
	}

	env := make([]string, 0, 12)
	for _, kv := range os.Environ() {
		if strings.HasPrefix(kv, "TERM=") {
			continue
		}
		env = append(env, kv)
	}
	env = append(env, "TERM=xterm-256color")
	cmd.Env = env

	ptmx, err := pty.StartWithSize(cmd, &pty.Winsize{
		Rows: rows,
		Cols: cols,
	})
	if err != nil {
		_ = conn.Close(websocket.StatusInternalError, "failed to allocate pty")
		return
	}

	openedAt := time.Now()
	actor, clientIP := claims.Username, claims.ClientIP
	if m.store != nil {
		_ = m.store.WriteAudit(context.Background(), actor, clientIP, "terminal.open", shell, "success",
			fmt.Sprintf("cwd=%s record=%v", cmd.Dir, record))
	}

	var recFile *os.File
	if record && m.cfg != nil {
		recDir := filepath.Join(m.cfg.Paths.LogDir, "terminals")
		if os.MkdirAll(recDir, 0o700) == nil {
			recName := fmt.Sprintf("%s-%s.log", openedAt.UTC().Format("20060102T150405Z"), actor)
			recFile, _ = os.OpenFile(filepath.Join(recDir, recName), os.O_CREATE|os.O_WRONLY|os.O_APPEND, 0o600)
		}
	}

	defer func() {
		_ = ptmx.Close()
		if cmd.Process != nil {
			_ = cmd.Process.Signal(syscall.SIGHUP)
			done := make(chan struct{})
			go func() {
				_, _ = cmd.Process.Wait()
				close(done)
			}()
			select {
			case <-done:
			case <-time.After(1 * time.Second):
				_ = cmd.Process.Kill()
				<-done
			}
		}
		if recFile != nil {
			_ = recFile.Close()
		}
		if m.store != nil {
			durSec := int(time.Since(openedAt).Seconds())
			_ = m.store.WriteAudit(context.Background(), actor, clientIP, "terminal.close", shell, "success",
				fmt.Sprintf("duration_sec=%d", durSec))
		}
	}()

	ctx, cancel := context.WithCancel(r.Context())
	defer cancel()

	var lastActiveUnixNano atomic.Int64
	lastActiveUnixNano.Store(time.Now().UnixNano())

	// Idle session watchdog (§9)
	go func() {
		checkInterval := m.idleTimeout / 4
		if checkInterval < 50*time.Millisecond {
			checkInterval = 50 * time.Millisecond
		}
		if checkInterval > 15*time.Second {
			checkInterval = 15 * time.Second
		}
		ticker := time.NewTicker(checkInterval)
		defer ticker.Stop()
		for {
			select {
			case <-ctx.Done():
				return
			case <-ticker.C:
				idle := time.Since(time.Unix(0, lastActiveUnixNano.Load()))
				if idle >= m.idleTimeout {
					writeCtx, c := context.WithTimeout(context.Background(), 2*time.Second)
					_ = conn.Write(writeCtx, websocket.MessageBinary, []byte("\r\n\x1b[33m[ZeroPanel: 终端会话空闲超时，已自动断开]\x1b[0m\r\n"))
					c()
					_ = conn.Close(websocket.StatusPolicyViolation, "idle timeout")
					cancel()
					return
				}
			}
		}
	}()

	// PTY stdout -> WebSocket binary frames (avoids split multi-byte UTF-8 frame errors)
	go func() {
		defer cancel()
		buf := make([]byte, 8192)
		for {
			n, err := ptmx.Read(buf)
			if n > 0 {
				chunk := buf[:n]
				if recFile != nil {
					_, _ = recFile.Write(chunk)
				}
				writeCtx, c := context.WithTimeout(ctx, 5*time.Second)
				wErr := conn.Write(writeCtx, websocket.MessageBinary, chunk)
				c()
				if wErr != nil {
					return
				}
			}
			if err != nil {
				if err != io.EOF {
					_ = conn.Close(websocket.StatusNormalClosure, "shell exited")
				} else {
					_ = conn.Close(websocket.StatusNormalClosure, "eof")
				}
				return
			}
		}
	}()

	// WebSocket -> PTY stdin / resize
	for {
		_, data, err := conn.Read(ctx)
		if err != nil {
			return
		}
		lastActiveUnixNano.Store(time.Now().UnixNano())

		var msg clientMsg
		if err := json.Unmarshal(data, &msg); err != nil {
			continue
		}
		switch msg.Type {
		case "input":
			if msg.Data != "" {
				_, _ = ptmx.Write([]byte(msg.Data))
			}
		case "resize":
			if msg.Cols >= 10 && msg.Rows >= 4 {
				_ = pty.Setsize(ptmx, &pty.Winsize{
					Cols: msg.Cols,
					Rows: msg.Rows,
				})
			}
		case "ping":
			// Activity timestamp already refreshed
		}
	}
}

func detectShell() string {
	candidates := []string{
		os.Getenv("SHELL"),
		"/bin/bash",
		"/usr/bin/bash",
		"/bin/ash",
		"/bin/zsh",
		"/bin/sh",
	}
	for _, sh := range candidates {
		if sh == "" {
			continue
		}
		if st, err := os.Stat(sh); err == nil && !st.IsDir() {
			return sh
		}
	}
	return "/bin/sh"
}

func parseDim(raw string, def, minVal, maxVal uint16) uint16 {
	n, err := strconv.Atoi(strings.TrimSpace(raw))
	if err != nil || n < int(minVal) || n > int(maxVal) {
		return def
	}
	return uint16(n)
}
