package cron

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"os"
	osexec "os/exec"
	osuser "os/user"
	"path/filepath"
	"strconv"
	"strings"
	"syscall"
	"time"

	"github.com/NotPeppa/ZeroPanel/internal/config"
	"github.com/NotPeppa/ZeroPanel/internal/notify"
	"github.com/NotPeppa/ZeroPanel/internal/security"
	"github.com/NotPeppa/ZeroPanel/internal/store"
	"github.com/NotPeppa/ZeroPanel/internal/system"
	sysCron "github.com/NotPeppa/ZeroPanel/internal/system/cron"
)

const maxStoredRunOutput = 64 * 1024

var fieldBounds = [5][2]int{
	{0, 59}, // minute
	{0, 23}, // hour
	{1, 31}, // day of month
	{1, 12}, // month
	{0, 7},  // day of week (0 and 7 are Sunday)
}

// ValidateSchedule strictly validates a 5-field standard cron expression to prevent syntax/newline injection.
func ValidateSchedule(expr string) error {
	if strings.ContainsAny(expr, "\r\n\t;#") {
		return errors.New("Cron 表达式包含非法字符")
	}
	fields := strings.Fields(strings.TrimSpace(expr))
	if len(fields) != 5 {
		return fmt.Errorf("Cron 表达式必须包含 5 个字段 (分 时 日 月 周)，当前为 %d 个", len(fields))
	}
	for idx, f := range fields {
		if err := validateCronField(f, fieldBounds[idx][0], fieldBounds[idx][1]); err != nil {
			return fmt.Errorf("第 %d 个字段 %q 无效: %w", idx+1, f, err)
		}
	}
	return nil
}

func validateCronField(field string, minVal, maxVal int) error {
	for _, part := range strings.Split(field, ",") {
		if part == "" {
			return errors.New("存在空列表项")
		}
		stepParts := strings.Split(part, "/")
		if len(stepParts) > 2 {
			return errors.New("无效步长语法")
		}
		if len(stepParts) == 2 {
			step, err := strconv.Atoi(stepParts[1])
			if err != nil || step < 1 || step > maxVal {
				return errors.New("步长必须为正整数")
			}
		}
		base := stepParts[0]
		if base == "*" {
			continue
		}
		if strings.Contains(base, "-") {
			rng := strings.Split(base, "-")
			if len(rng) != 2 {
				return errors.New("无效区间语法")
			}
			a, err1 := strconv.Atoi(rng[0])
			b, err2 := strconv.Atoi(rng[1])
			if err1 != nil || err2 != nil || a < minVal || b > maxVal || a > b {
				return fmt.Errorf("区间需在 %d-%d 之间", minVal, maxVal)
			}
		} else {
			v, err := strconv.Atoi(base)
			if err != nil || v < minVal || v > maxVal {
				return fmt.Errorf("数值需在 %d-%d 之间", minVal, maxVal)
			}
		}
	}
	return nil
}

// SyncSystemCron renders enabled SQLite cron jobs to the OS cron file (§9.1).
func SyncSystemCron(ctx context.Context, plat system.Platform, cfgPath string, cfg *config.Config, st *store.Store) error {
	jobs, err := st.ListCronJobs(ctx)
	if err != nil {
		return err
	}

	exe, err := os.Executable()
	if err != nil || exe == "" {
		exe = "/usr/local/bin/zp"
	}

	var entries []system.CronEntry
	// Daily automatic ACME certificate renewal entry (§9.1)
	var renewCmd string
	if cfgPath != "" && cfgPath != config.DefaultConfigPath {
		renewCmd = fmt.Sprintf("%s --config %s cert-renew", exe, cfgPath)
	} else {
		renewCmd = fmt.Sprintf("%s cert-renew", exe)
	}
	entries = append(entries, system.CronEntry{
		ID:       0,
		Schedule: "15 3 * * *",
		Command:  renewCmd,
	})

	// Optional scheduled panel backup entry (§10.6)
	if autoEnabled, _ := st.GetSetting(ctx, "backup_auto_enabled"); autoEnabled == "true" {
		sched, _ := st.GetSetting(ctx, "backup_auto_schedule")
		if ValidateSchedule(sched) != nil {
			sched = "30 2 * * *"
		}
		keepStr, _ := st.GetSetting(ctx, "backup_keep_count")
		keep, err := strconv.Atoi(strings.TrimSpace(keepStr))
		if err != nil || keep < 1 {
			keep = 7
		}
		var bkpCmd string
		if cfgPath != "" && cfgPath != config.DefaultConfigPath {
			bkpCmd = fmt.Sprintf("%s --config %s backup --keep %d", exe, cfgPath, keep)
		} else {
			bkpCmd = fmt.Sprintf("%s backup --keep %d", exe, keep)
		}
		entries = append(entries, system.CronEntry{
			ID:       0,
			Schedule: sched,
			Command:  bkpCmd,
		})
	}

	// Reverse order because ListCronJobs returns DESC, keep stable ASC IDs in crontab
	for i := len(jobs) - 1; i >= 0; i-- {
		j := jobs[i]
		if !j.Enabled {
			continue
		}
		var cmdStr string
		if cfgPath != "" && cfgPath != config.DefaultConfigPath {
			cmdStr = fmt.Sprintf("%s --config %s cron-run %d", exe, cfgPath, j.ID)
		} else {
			cmdStr = fmt.Sprintf("%s cron-run %d", exe, j.ID)
		}
		entries = append(entries, system.CronEntry{
			ID:       j.ID,
			Schedule: j.Schedule,
			Command:  cmdStr,
		})
	}

	var backend system.CronBackend
	if os.Geteuid() == 0 {
		backend = plat.Cron()
	} else {
		fallbackFile := filepath.Join(cfg.Paths.DataDir, "cron", "zeropanel.crontab")
		backend = sysCron.NewBackendAtPath(plat.Info().Family, fallbackFile)
	}
	return backend.Sync(entries)
}

// ExecuteJob runs a single cron job (usable both by standalone `zp cron-run <id>` when daemon is stopped and by Web API).
func ExecuteJob(ctx context.Context, cfg *config.Config, st *store.Store, jobID int64) (*store.CronRun, error) {
	job, err := st.GetCronJob(ctx, jobID)
	if err != nil {
		return nil, err
	}

	timeout := time.Duration(job.TimeoutSec) * time.Second
	if timeout <= 0 {
		timeout = time.Hour
	}
	runCtx, cancel := context.WithTimeout(ctx, timeout)
	defer cancel()

	started := time.Now()
	cmd := osexec.CommandContext(runCtx, "/bin/sh", "-c", job.Command)

	// Drop privileges from root to target run_user when specified (§9.3.1).
	if os.Geteuid() == 0 && job.RunUser != "" && job.RunUser != "root" {
		u, err := osuser.Lookup(job.RunUser)
		if err != nil {
			fin := time.Now()
			rec := &store.CronRun{
				JobID:      job.ID,
				StartedAt:  started,
				FinishedAt: &fin,
				DurationMs: fin.Sub(started).Milliseconds(),
				ExitCode:   -1,
				Status:     "failed",
				Output:     fmt.Sprintf("lookup run_user %q failed: %v", job.RunUser, err),
			}
			_ = st.RecordCronRun(ctx, rec)
			return rec, err
		}
		uid, _ := strconv.Atoi(u.Uid)
		gid, _ := strconv.Atoi(u.Gid)
		cmd.SysProcAttr = &syscall.SysProcAttr{
			Credential: &syscall.Credential{
				Uid: uint32(uid),
				Gid: uint32(gid),
			},
		}
		if u.HomeDir != "" {
			if stDir, err := os.Stat(u.HomeDir); err == nil && stDir.IsDir() {
				cmd.Dir = u.HomeDir
			}
		}
		cmd.Env = append(os.Environ(), "USER="+u.Username, "LOGNAME="+u.Username, "HOME="+u.HomeDir)
	}

	var outBuf bytes.Buffer
	cmd.Stdout = &outBuf
	cmd.Stderr = &outBuf

	runErr := cmd.Run()
	fin := time.Now()
	durMs := fin.Sub(started).Milliseconds()

	exitCode := 0
	status := "success"
	if runErr != nil {
		if errors.Is(runCtx.Err(), context.DeadlineExceeded) {
			status = "timeout"
			exitCode = -1
		} else {
			status = "failed"
			var exitErr *osexec.ExitError
			if errors.As(runErr, &exitErr) {
				exitCode = exitErr.ExitCode()
			} else {
				exitCode = -1
			}
		}
	}

	outputStr := outBuf.String()
	if len(outputStr) > maxStoredRunOutput {
		outputStr = outputStr[len(outputStr)-maxStoredRunOutput:]
	}

	// Append run output to <log_dir>/cron/<job-id>.log (§6)
	if cfg != nil && cfg.Paths.LogDir != "" {
		cronLogDir := filepath.Join(cfg.Paths.LogDir, "cron")
		if os.MkdirAll(cronLogDir, 0o750) == nil {
			logFile := filepath.Join(cronLogDir, fmt.Sprintf("%d.log", job.ID))
			if f, err := os.OpenFile(logFile, os.O_CREATE|os.O_WRONLY|os.O_APPEND, 0o640); err == nil {
				fmt.Fprintf(f, "=== [%s] status=%s exit=%d duration=%dms ===\n%s\n",
					started.Format(time.RFC3339), status, exitCode, durMs, outputStr)
				_ = f.Close()
			}
		}
	}

	rec := &store.CronRun{
		JobID:      job.ID,
		StartedAt:  started,
		FinishedAt: &fin,
		DurationMs: durMs,
		ExitCode:   exitCode,
		Status:     status,
		Output:     outputStr,
	}
	if err := st.RecordCronRun(context.Background(), rec); err != nil {
		return rec, err
	}
	if status != "success" {
		notifyCronFailure(context.Background(), cfg, st, job, rec)
	}
	return rec, nil
}

func notifyCronFailure(ctx context.Context, cfg *config.Config, st *store.Store, job *store.CronJob, rec *store.CronRun) {
	var sb *security.SealBox
	if cfg != nil && cfg.SecretKeyPath() != "" {
		if mk, err := security.LoadOrCreateSecretKey(cfg.SecretKeyPath()); err == nil {
			sb, _ = security.NewSealBox(mk)
		}
	}
	eng := notify.NewEngine(st, sb, notify.Hooks{})
	if !eng.LoadPolicy(ctx).CronFailEnabled {
		return
	}
	snippet := strings.TrimSpace(rec.Output)
	if runes := []rune(snippet); len(runes) > 300 {
		snippet = "..." + string(runes[len(runes)-300:])
	}
	sev := "warning"
	if rec.Status == "timeout" {
		sev = "critical"
	}
	body := fmt.Sprintf("计划任务「%s」执行异常 (status=%s, exit=%d, 耗时=%dms)。", job.Name, rec.Status, rec.ExitCode, rec.DurationMs)
	if snippet != "" {
		body += "\n\n最近输出片段:\n" + snippet
	}
	_, _ = eng.Emit(ctx, notify.Message{
		EventKey: fmt.Sprintf("cron.fail.%d", job.ID),
		Category: "cron",
		Severity: sev,
		Title:    fmt.Sprintf("计划任务执行失败 (%s)", job.Name),
		Body:     body,
	}, false)
}
