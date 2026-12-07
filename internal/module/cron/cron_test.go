package cron

import (
	"context"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/NotPeppa/ZeroPanel/internal/config"
	"github.com/NotPeppa/ZeroPanel/internal/store"
)

func TestValidateSchedule(t *testing.T) {
	valid := []string{
		"* * * * *",
		"*/5 * * * *",
		"0 2 * * 1-5",
		"15,45 8-18/2 1 1,6 0",
	}
	for _, s := range valid {
		if err := ValidateSchedule(s); err != nil {
			t.Fatalf("expected %q to be valid, got %v", s, err)
		}
	}

	invalid := []string{
		"* * * *",
		"* * * * * *",
		"60 * * * *",
		"* 24 * * *",
		"* * * * *\nrm -rf /",
		"* * * * * ; whoami",
	}
	for _, s := range invalid {
		if err := ValidateSchedule(s); err == nil {
			t.Fatalf("expected %q to be rejected", s)
		}
	}
}

func TestStandaloneExecuteJobSuccessAndTimeout(t *testing.T) {
	ctx := context.Background()
	tmp := t.TempDir()

	cfg, _ := config.Default()
	cfg.Paths.DataDir = filepath.Join(tmp, "data")
	cfg.Paths.LogDir = filepath.Join(tmp, "log")

	st, err := store.Open(cfg.DBPath())
	if err != nil {
		t.Fatal(err)
	}
	defer st.Close()

	job1, err := st.CreateCronJob(ctx, &store.CronJob{
		Name:       "echo-job",
		Schedule:   "*/5 * * * *",
		Command:    "printf 'CRON_STANDALONE_%s' 'OK'",
		RunUser:    "root",
		TimeoutSec: 10,
		Enabled:    true,
	})
	if err != nil {
		t.Fatal(err)
	}

	rec, err := ExecuteJob(ctx, cfg, st, job1.ID)
	if err != nil {
		t.Fatalf("ExecuteJob: %v", err)
	}
	if rec.Status != "success" || !strings.Contains(rec.Output, "CRON_STANDALONE_OK") {
		t.Fatalf("unexpected cron run result: %+v", rec)
	}

	logBytes, err := os.ReadFile(filepath.Join(cfg.Paths.LogDir, "cron", "1.log"))
	if err != nil || !strings.Contains(string(logBytes), "CRON_STANDALONE_OK") {
		t.Fatalf("expected cron log file written: err=%v", err)
	}

	// Timeout enforcement test
	job2, err := st.CreateCronJob(ctx, &store.CronJob{
		Name:       "slow-job",
		Schedule:   "0 * * * *",
		Command:    "sleep 3",
		RunUser:    "root",
		TimeoutSec: 1,
		Enabled:    true,
	})
	if err != nil {
		t.Fatal(err)
	}
	rec2, _ := ExecuteJob(ctx, cfg, st, job2.ID)
	if rec2.Status != "timeout" {
		t.Fatalf("expected timeout status, got %+v", rec2)
	}
}
