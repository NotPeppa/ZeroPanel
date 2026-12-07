package task

import (
	"context"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"sync"

	"github.com/NotPeppa/ZeroPanel/internal/security"
	"github.com/NotPeppa/ZeroPanel/internal/store"
)

type Func func(ctx context.Context, logOut io.Writer, setProgress func(int)) error

// Manager executes asynchronous long-running tasks with per-resource serialization (§12.1).
type Manager struct {
	store  *store.Store
	logDir string

	mu            sync.Mutex
	resourceLocks map[string]*sync.Mutex
}

func NewManager(st *store.Store, logDir string) *Manager {
	return &Manager{
		store:         st,
		logDir:        filepath.Join(logDir, "tasks"),
		resourceLocks: make(map[string]*sync.Mutex),
	}
}

func (m *Manager) getResourceMutex(key string) *sync.Mutex {
	if key == "" {
		key = "global"
	}
	m.mu.Lock()
	defer m.mu.Unlock()
	lk, ok := m.resourceLocks[key]
	if !ok {
		lk = &sync.Mutex{}
		m.resourceLocks[key] = lk
	}
	return lk
}

func (m *Manager) Submit(ctx context.Context, taskType, resourceKey, actor string, fn Func) (*store.TaskRecord, error) {
	id, err := security.RandomToken(12)
	if err != nil {
		return nil, err
	}
	if err := os.MkdirAll(m.logDir, 0o750); err != nil {
		return nil, err
	}
	logPath := filepath.Join(m.logDir, id+".log")

	rec := &store.TaskRecord{
		ID:       id,
		Type:     taskType,
		NodeID:   "local",
		Status:   "pending",
		Progress: 0,
		LogPath:  logPath,
		Actor:    actor,
	}
	if err := m.store.CreateTask(ctx, rec); err != nil {
		return nil, err
	}

	resLock := m.getResourceMutex(resourceKey)
	go func() {
		resLock.Lock()
		defer resLock.Unlock()

		bgCtx := context.Background()
		_ = m.store.UpdateTaskState(bgCtx, id, "running", 5, "")

		logFile, err := os.OpenFile(logPath, os.O_CREATE|os.O_WRONLY|os.O_APPEND, 0o640)
		if err != nil {
			_ = m.store.UpdateTaskState(bgCtx, id, "failed", 0, err.Error())
			return
		}
		defer logFile.Close()

		setProgress := func(pct int) {
			if pct < 0 {
				pct = 0
			}
			if pct > 99 {
				pct = 99
			}
			_ = m.store.UpdateTaskState(bgCtx, id, "running", pct, "")
		}

		runErr := fn(bgCtx, logFile, setProgress)
		if runErr != nil {
			fmt.Fprintf(logFile, "\n[ERROR] %v\n", runErr)
			_ = m.store.UpdateTaskState(bgCtx, id, "failed", 100, runErr.Error())
			return
		}
		fmt.Fprintln(logFile, "\n[OK] Task completed successfully.")
		_ = m.store.UpdateTaskState(bgCtx, id, "success", 100, "")
	}()

	return rec, nil
}

func (m *Manager) ReadLog(rec *store.TaskRecord) string {
	if rec == nil || rec.LogPath == "" {
		return ""
	}
	raw, err := os.ReadFile(rec.LogPath)
	if err != nil {
		return ""
	}
	const maxTail = 128 * 1024
	if len(raw) > maxTail {
		raw = raw[len(raw)-maxTail:]
	}
	return string(raw)
}
