package store

import (
	"context"
	"database/sql"
	"errors"
	"time"
)

type CronJob struct {
	ID         int64      `json:"id"`
	Name       string     `json:"name"`
	Schedule   string     `json:"schedule"`
	Command    string     `json:"command"`
	RunUser    string     `json:"run_user"`
	TimeoutSec int        `json:"timeout_sec"`
	Enabled    bool       `json:"enabled"`
	LastStatus string     `json:"last_status"`
	LastRunAt  *time.Time `json:"last_run_at,omitempty"`
	CreatedAt  time.Time  `json:"created_at"`
	UpdatedAt  time.Time  `json:"updated_at"`
}

type CronRun struct {
	ID         int64      `json:"id"`
	JobID      int64      `json:"job_id"`
	StartedAt  time.Time  `json:"started_at"`
	FinishedAt *time.Time `json:"finished_at,omitempty"`
	DurationMs int64      `json:"duration_ms"`
	ExitCode   int        `json:"exit_code"`
	Status     string     `json:"status"`
	Output     string     `json:"output"`
}

type FirewallRule struct {
	ID        int64     `json:"id"`
	RuleType  string    `json:"rule_type"` // "port" | "ip"
	Action    string    `json:"action"`    // "allow" | "drop"
	Proto     string    `json:"proto"`     // "tcp" | "udp" | "both"
	PortRange string    `json:"port_range"`
	SourceIP  string    `json:"source_ip"`
	Remark    string    `json:"remark"`
	CreatedAt time.Time `json:"created_at"`
}

type RepoConsent struct {
	RepoID      string    `json:"repo_id"`
	ConsentedBy string    `json:"consented_by"`
	ConsentedAt time.Time `json:"consented_at"`
}

// --- Cron Jobs & Runs ---

func (s *Store) CreateCronJob(ctx context.Context, job *CronJob) (*CronJob, error) {
	now := time.Now().UTC()
	nowStr := now.Format(time.RFC3339)
	enabledInt := 0
	if job.Enabled {
		enabledInt = 1
	}
	if job.RunUser == "" {
		job.RunUser = "root"
	}
	if job.TimeoutSec <= 0 {
		job.TimeoutSec = 3600
	}
	res, err := s.db.ExecContext(ctx,
		`INSERT INTO cron_jobs (name, schedule, command, run_user, timeout_sec, enabled, last_status, last_run_at, created_at, updated_at)
		 VALUES (?, ?, ?, ?, ?, ?, '', '', ?, ?)`,
		job.Name, job.Schedule, job.Command, job.RunUser, job.TimeoutSec, enabledInt, nowStr, nowStr)
	if err != nil {
		return nil, err
	}
	id, err := res.LastInsertId()
	if err != nil {
		return nil, err
	}
	out := *job
	out.ID = id
	out.CreatedAt = now
	out.UpdatedAt = now
	return &out, nil
}

func (s *Store) UpdateCronJob(ctx context.Context, job *CronJob) error {
	nowStr := time.Now().UTC().Format(time.RFC3339)
	enabledInt := 0
	if job.Enabled {
		enabledInt = 1
	}
	res, err := s.db.ExecContext(ctx,
		`UPDATE cron_jobs SET name = ?, schedule = ?, command = ?, run_user = ?, timeout_sec = ?, enabled = ?, updated_at = ?
		 WHERE id = ?`,
		job.Name, job.Schedule, job.Command, job.RunUser, job.TimeoutSec, enabledInt, nowStr, job.ID)
	if err != nil {
		return err
	}
	if n, _ := res.RowsAffected(); n == 0 {
		return ErrNotFound
	}
	return nil
}

func (s *Store) SetCronJobEnabled(ctx context.Context, id int64, enabled bool) error {
	nowStr := time.Now().UTC().Format(time.RFC3339)
	v := 0
	if enabled {
		v = 1
	}
	res, err := s.db.ExecContext(ctx, `UPDATE cron_jobs SET enabled = ?, updated_at = ? WHERE id = ?`, v, nowStr, id)
	if err != nil {
		return err
	}
	if n, _ := res.RowsAffected(); n == 0 {
		return ErrNotFound
	}
	return nil
}

func (s *Store) DeleteCronJob(ctx context.Context, id int64) error {
	res, err := s.db.ExecContext(ctx, `DELETE FROM cron_jobs WHERE id = ?`, id)
	if err != nil {
		return err
	}
	if n, _ := res.RowsAffected(); n == 0 {
		return ErrNotFound
	}
	return nil
}

func (s *Store) GetCronJob(ctx context.Context, id int64) (*CronJob, error) {
	row := s.db.QueryRowContext(ctx,
		`SELECT id, name, schedule, command, run_user, timeout_sec, enabled, last_status, last_run_at, created_at, updated_at
		 FROM cron_jobs WHERE id = ?`, id)
	return scanCronJob(row)
}

func (s *Store) ListCronJobs(ctx context.Context) ([]CronJob, error) {
	rows, err := s.db.QueryContext(ctx,
		`SELECT id, name, schedule, command, run_user, timeout_sec, enabled, last_status, last_run_at, created_at, updated_at
		 FROM cron_jobs ORDER BY id DESC`)
	if err != nil {
		return nil, err
	}
	defer rows.Close()

	var list []CronJob
	for rows.Next() {
		var j CronJob
		var enabledInt int
		var lastRunStr, createdStr, updatedStr string
		if err := rows.Scan(&j.ID, &j.Name, &j.Schedule, &j.Command, &j.RunUser, &j.TimeoutSec,
			&enabledInt, &j.LastStatus, &lastRunStr, &createdStr, &updatedStr); err != nil {
			return nil, err
		}
		j.Enabled = enabledInt != 0
		j.CreatedAt, _ = time.Parse(time.RFC3339, createdStr)
		j.UpdatedAt, _ = time.Parse(time.RFC3339, updatedStr)
		if lastRunStr != "" {
			if t, err := time.Parse(time.RFC3339, lastRunStr); err == nil {
				j.LastRunAt = &t
			}
		}
		list = append(list, j)
	}
	return list, rows.Err()
}

func scanCronJob(row *sql.Row) (*CronJob, error) {
	var j CronJob
	var enabledInt int
	var lastRunStr, createdStr, updatedStr string
	err := row.Scan(&j.ID, &j.Name, &j.Schedule, &j.Command, &j.RunUser, &j.TimeoutSec,
		&enabledInt, &j.LastStatus, &lastRunStr, &createdStr, &updatedStr)
	if errors.Is(err, sql.ErrNoRows) {
		return nil, ErrNotFound
	}
	if err != nil {
		return nil, err
	}
	j.Enabled = enabledInt != 0
	j.CreatedAt, _ = time.Parse(time.RFC3339, createdStr)
	j.UpdatedAt, _ = time.Parse(time.RFC3339, updatedStr)
	if lastRunStr != "" {
		if t, err := time.Parse(time.RFC3339, lastRunStr); err == nil {
			j.LastRunAt = &t
		}
	}
	return &j, nil
}

func (s *Store) RecordCronRun(ctx context.Context, run *CronRun) error {
	finStr := ""
	if run.FinishedAt != nil {
		finStr = run.FinishedAt.UTC().Format(time.RFC3339)
	}
	_, err := s.db.ExecContext(ctx,
		`INSERT INTO cron_runs (job_id, started_at, finished_at, duration_ms, exit_code, status, output)
		 VALUES (?, ?, ?, ?, ?, ?, ?)`,
		run.JobID, run.StartedAt.UTC().Format(time.RFC3339), finStr, run.DurationMs, run.ExitCode, run.Status, run.Output)
	if err != nil {
		return err
	}
	// Update job summary and prune old run records beyond latest 50 per job
	_, _ = s.db.ExecContext(ctx,
		`UPDATE cron_jobs SET last_status = ?, last_run_at = ? WHERE id = ?`,
		run.Status, run.StartedAt.UTC().Format(time.RFC3339), run.JobID)
	_, _ = s.db.ExecContext(ctx,
		`DELETE FROM cron_runs WHERE job_id = ? AND id NOT IN (
			SELECT id FROM cron_runs WHERE job_id = ? ORDER BY id DESC LIMIT 50
		)`, run.JobID, run.JobID)
	return nil
}

func (s *Store) ListCronRuns(ctx context.Context, jobID int64, limit int) ([]CronRun, error) {
	if limit <= 0 || limit > 100 {
		limit = 20
	}
	rows, err := s.db.QueryContext(ctx,
		`SELECT id, job_id, started_at, finished_at, duration_ms, exit_code, status, output
		 FROM cron_runs WHERE job_id = ? ORDER BY id DESC LIMIT ?`, jobID, limit)
	if err != nil {
		return nil, err
	}
	defer rows.Close()

	var list []CronRun
	for rows.Next() {
		var r CronRun
		var startStr, finStr string
		if err := rows.Scan(&r.ID, &r.JobID, &startStr, &finStr, &r.DurationMs, &r.ExitCode, &r.Status, &r.Output); err != nil {
			return nil, err
		}
		r.StartedAt, _ = time.Parse(time.RFC3339, startStr)
		if finStr != "" {
			if t, err := time.Parse(time.RFC3339, finStr); err == nil {
				r.FinishedAt = &t
			}
		}
		list = append(list, r)
	}
	return list, rows.Err()
}

// --- Firewall Rules ---

func (s *Store) CreateFirewallRule(ctx context.Context, r *FirewallRule) (*FirewallRule, error) {
	now := time.Now().UTC()
	res, err := s.db.ExecContext(ctx,
		`INSERT INTO firewall_rules (rule_type, action, proto, port_range, source_ip, remark, created_at)
		 VALUES (?, ?, ?, ?, ?, ?, ?)`,
		r.RuleType, r.Action, r.Proto, r.PortRange, r.SourceIP, r.Remark, now.Format(time.RFC3339))
	if err != nil {
		return nil, err
	}
	id, err := res.LastInsertId()
	if err != nil {
		return nil, err
	}
	out := *r
	out.ID = id
	out.CreatedAt = now
	return &out, nil
}

func (s *Store) GetFirewallRule(ctx context.Context, id int64) (*FirewallRule, error) {
	var r FirewallRule
	var createdStr string
	err := s.db.QueryRowContext(ctx,
		`SELECT id, rule_type, action, proto, port_range, source_ip, remark, created_at
		 FROM firewall_rules WHERE id = ?`, id).Scan(
		&r.ID, &r.RuleType, &r.Action, &r.Proto, &r.PortRange, &r.SourceIP, &r.Remark, &createdStr)
	if errors.Is(err, sql.ErrNoRows) {
		return nil, ErrNotFound
	}
	if err != nil {
		return nil, err
	}
	r.CreatedAt, _ = time.Parse(time.RFC3339, createdStr)
	return &r, nil
}

func (s *Store) ListFirewallRules(ctx context.Context) ([]FirewallRule, error) {
	rows, err := s.db.QueryContext(ctx,
		`SELECT id, rule_type, action, proto, port_range, source_ip, remark, created_at
		 FROM firewall_rules ORDER BY id DESC`)
	if err != nil {
		return nil, err
	}
	defer rows.Close()

	var list []FirewallRule
	for rows.Next() {
		var r FirewallRule
		var createdStr string
		if err := rows.Scan(&r.ID, &r.RuleType, &r.Action, &r.Proto, &r.PortRange, &r.SourceIP, &r.Remark, &createdStr); err != nil {
			return nil, err
		}
		r.CreatedAt, _ = time.Parse(time.RFC3339, createdStr)
		list = append(list, r)
	}
	return list, rows.Err()
}

func (s *Store) DeleteFirewallRule(ctx context.Context, id int64) error {
	res, err := s.db.ExecContext(ctx, `DELETE FROM firewall_rules WHERE id = ?`, id)
	if err != nil {
		return err
	}
	if n, _ := res.RowsAffected(); n == 0 {
		return ErrNotFound
	}
	return nil
}

// --- L3 Repository Consents (§8.1.1) ---

func (s *Store) HasRepoConsent(ctx context.Context, repoID string) (bool, error) {
	var n int
	if err := s.db.QueryRowContext(ctx, `SELECT COUNT(*) FROM repo_consents WHERE repo_id = ?`, repoID).Scan(&n); err != nil {
		return false, err
	}
	return n > 0, nil
}

func (s *Store) GrantRepoConsent(ctx context.Context, repoID, actor string) error {
	nowStr := time.Now().UTC().Format(time.RFC3339)
	_, err := s.db.ExecContext(ctx,
		`INSERT INTO repo_consents (repo_id, consented_by, consented_at) VALUES (?, ?, ?)
		 ON CONFLICT(repo_id) DO UPDATE SET consented_by = excluded.consented_by, consented_at = excluded.consented_at`,
		repoID, actor, nowStr)
	return err
}

func (s *Store) ListRepoConsents(ctx context.Context) ([]RepoConsent, error) {
	rows, err := s.db.QueryContext(ctx, `SELECT repo_id, consented_by, consented_at FROM repo_consents ORDER BY repo_id ASC`)
	if err != nil {
		return nil, err
	}
	defer rows.Close()

	var list []RepoConsent
	for rows.Next() {
		var rc RepoConsent
		var ts string
		if err := rows.Scan(&rc.RepoID, &rc.ConsentedBy, &ts); err != nil {
			return nil, err
		}
		rc.ConsentedAt, _ = time.Parse(time.RFC3339, ts)
		list = append(list, rc)
	}
	return list, rows.Err()
}
