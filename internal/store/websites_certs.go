package store

import (
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"strings"
	"time"
)

type DNSAccount struct {
	ID             int64     `json:"id"`
	Name           string    `json:"name"`
	Provider       string    `json:"provider"` // "cloudflare" | "alidns" | "dnspod"
	CredentialsEnc string    `json:"-"`
	CreatedAt      time.Time `json:"created_at"`
}

type Certificate struct {
	ID              int64     `json:"id"`
	Name            string    `json:"name"`
	Domains         []string  `json:"domains"`
	Source          string    `json:"source"`         // "acme" | "custom" | "self-signed"
	ChallengeType   string    `json:"challenge_type"` // "http-01" | "dns-01" | "none"
	DNSAccountID    int64     `json:"dns_account_id"`
	ACMEEmail       string    `json:"acme_email"`
	ACMEDirectory   string    `json:"acme_directory"`
	AcctKeyEnc      string    `json:"-"`
	CertPath        string    `json:"cert_path"`
	KeyPath         string    `json:"key_path"`
	Issuer          string    `json:"issuer"`
	NotBefore       time.Time `json:"not_before"`
	NotAfter        time.Time `json:"not_after"`
	AutoRenew       bool      `json:"auto_renew"`
	LastRenewStatus string    `json:"last_renew_status"`
	LastRenewError  string    `json:"last_renew_error"`
	CreatedAt       time.Time `json:"created_at"`
	UpdatedAt       time.Time `json:"updated_at"`
}

type Site struct {
	ID             int64     `json:"id"`
	Name           string    `json:"name"`
	Domains        []string  `json:"domains"`
	SiteType       string    `json:"site_type"` // "static" | "proxy" | "php" | "java" | "python"
	RootDir        string    `json:"root_dir"`
	ProxyUpstream  string    `json:"proxy_upstream"`
	PHPVersion     string    `json:"php_version"`
	SiteUser       string    `json:"site_user"`
	WritableDirs   []string  `json:"writable_dirs"`
	FPMMaxChildren int       `json:"fpm_max_children"`
	AppPort        int       `json:"app_port"`
	AppRuntime     string    `json:"app_runtime"`
	PythonRuntime  string    `json:"python_runtime"`
	AppEntry       string    `json:"app_entry"`
	AppArgs        string    `json:"app_args"`
	AppEnv         string    `json:"app_env"`
	CertID         int64     `json:"cert_id"`
	ForceHTTPS     bool      `json:"force_https"`
	HTTP2Enabled   bool      `json:"http2_enabled"`
	GzipEnabled    bool      `json:"gzip_enabled"`
	IndexFiles     string    `json:"index_files"`
	CustomConfig   string    `json:"custom_config"`
	RawWebConfig   string    `json:"raw_web_config"`
	RawServiceUnit string    `json:"raw_service_unit"`
	Enabled        bool      `json:"enabled"`
	CreatedAt      time.Time `json:"created_at"`
	UpdatedAt      time.Time `json:"updated_at"`
}

type TaskRecord struct {
	ID        string    `json:"id"`
	Type      string    `json:"type"`
	NodeID    string    `json:"node_id"`
	Status    string    `json:"status"` // pending | running | success | failed | interrupted
	Progress  int       `json:"progress"`
	LogPath   string    `json:"log_path"`
	Actor     string    `json:"actor"`
	ErrorMsg  string    `json:"error_msg"`
	CreatedAt time.Time `json:"created_at"`
	UpdatedAt time.Time `json:"updated_at"`
}

// --- Web Server Active Engine ---

func (s *Store) GetActiveWebServer(ctx context.Context) (string, error) {
	var eng string
	err := s.db.QueryRowContext(ctx, `SELECT active_engine FROM web_server WHERE id = 1`).Scan(&eng)
	if errors.Is(err, sql.ErrNoRows) {
		return "", nil
	}
	return eng, err
}

func (s *Store) SetActiveWebServer(ctx context.Context, engine string) error {
	now := time.Now().UTC().Format(time.RFC3339)
	_, err := s.db.ExecContext(ctx,
		`INSERT INTO web_server (id, active_engine, updated_at) VALUES (1, ?, ?)
		 ON CONFLICT(id) DO UPDATE SET active_engine = excluded.active_engine, updated_at = excluded.updated_at`,
		strings.TrimSpace(engine), now)
	return err
}

// --- Tasks (§12.1) ---

func (s *Store) CreateTask(ctx context.Context, t *TaskRecord) error {
	now := time.Now().UTC()
	nowStr := now.Format(time.RFC3339)
	if t.NodeID == "" {
		t.NodeID = "local"
	}
	_, err := s.db.ExecContext(ctx,
		`INSERT INTO tasks (id, type, node_id, status, progress, log_path, actor, error_msg, created_at, updated_at)
		 VALUES (?, ?, ?, ?, ?, ?, ?, '', ?, ?)`,
		t.ID, t.Type, t.NodeID, t.Status, t.Progress, t.LogPath, t.Actor, nowStr, nowStr)
	if err == nil {
		t.CreatedAt = now
		t.UpdatedAt = now
	}
	return err
}

func (s *Store) UpdateTaskState(ctx context.Context, id, status string, progress int, errMsg string) error {
	nowStr := time.Now().UTC().Format(time.RFC3339)
	_, err := s.db.ExecContext(ctx,
		`UPDATE tasks SET status = ?, progress = ?, error_msg = ?, updated_at = ? WHERE id = ?`,
		status, progress, errMsg, nowStr, id)
	return err
}

func (s *Store) GetTask(ctx context.Context, id string) (*TaskRecord, error) {
	var t TaskRecord
	var createdStr, updatedStr string
	err := s.db.QueryRowContext(ctx,
		`SELECT id, type, node_id, status, progress, log_path, actor, error_msg, created_at, updated_at
		 FROM tasks WHERE id = ?`, id).Scan(
		&t.ID, &t.Type, &t.NodeID, &t.Status, &t.Progress, &t.LogPath, &t.Actor, &t.ErrorMsg, &createdStr, &updatedStr)
	if errors.Is(err, sql.ErrNoRows) {
		return nil, ErrNotFound
	}
	if err != nil {
		return nil, err
	}
	t.CreatedAt, _ = time.Parse(time.RFC3339, createdStr)
	t.UpdatedAt, _ = time.Parse(time.RFC3339, updatedStr)
	return &t, nil
}

func (s *Store) ListRecentTasks(ctx context.Context, limit int) ([]TaskRecord, error) {
	if limit <= 0 || limit > 100 {
		limit = 20
	}
	rows, err := s.db.QueryContext(ctx,
		`SELECT id, type, node_id, status, progress, log_path, actor, error_msg, created_at, updated_at
		 FROM tasks ORDER BY created_at DESC LIMIT ?`, limit)
	if err != nil {
		return nil, err
	}
	defer rows.Close()

	var list []TaskRecord
	for rows.Next() {
		var t TaskRecord
		var createdStr, updatedStr string
		if err := rows.Scan(&t.ID, &t.Type, &t.NodeID, &t.Status, &t.Progress, &t.LogPath, &t.Actor, &t.ErrorMsg, &createdStr, &updatedStr); err != nil {
			return nil, err
		}
		t.CreatedAt, _ = time.Parse(time.RFC3339, createdStr)
		t.UpdatedAt, _ = time.Parse(time.RFC3339, updatedStr)
		list = append(list, t)
	}
	return list, rows.Err()
}

// --- DNS Accounts ---

func (s *Store) CreateDNSAccount(ctx context.Context, name, provider, credentialsEnc string) (*DNSAccount, error) {
	now := time.Now().UTC()
	res, err := s.db.ExecContext(ctx,
		`INSERT INTO dns_accounts (name, provider, credentials_enc, created_at) VALUES (?, ?, ?, ?)`,
		name, provider, credentialsEnc, now.Format(time.RFC3339))
	if err != nil {
		return nil, err
	}
	id, err := res.LastInsertId()
	if err != nil {
		return nil, err
	}
	return &DNSAccount{
		ID:             id,
		Name:           name,
		Provider:       provider,
		CredentialsEnc: credentialsEnc,
		CreatedAt:      now,
	}, nil
}

func (s *Store) GetDNSAccount(ctx context.Context, id int64) (*DNSAccount, error) {
	var a DNSAccount
	var createdStr string
	err := s.db.QueryRowContext(ctx,
		`SELECT id, name, provider, credentials_enc, created_at FROM dns_accounts WHERE id = ?`, id).Scan(
		&a.ID, &a.Name, &a.Provider, &a.CredentialsEnc, &createdStr)
	if errors.Is(err, sql.ErrNoRows) {
		return nil, ErrNotFound
	}
	if err != nil {
		return nil, err
	}
	a.CreatedAt, _ = time.Parse(time.RFC3339, createdStr)
	return &a, nil
}

func (s *Store) ListDNSAccounts(ctx context.Context) ([]DNSAccount, error) {
	rows, err := s.db.QueryContext(ctx,
		`SELECT id, name, provider, credentials_enc, created_at FROM dns_accounts ORDER BY id DESC`)
	if err != nil {
		return nil, err
	}
	defer rows.Close()

	var list []DNSAccount
	for rows.Next() {
		var a DNSAccount
		var createdStr string
		if err := rows.Scan(&a.ID, &a.Name, &a.Provider, &a.CredentialsEnc, &createdStr); err != nil {
			return nil, err
		}
		a.CreatedAt, _ = time.Parse(time.RFC3339, createdStr)
		list = append(list, a)
	}
	return list, rows.Err()
}

func (s *Store) DeleteDNSAccount(ctx context.Context, id int64) error {
	res, err := s.db.ExecContext(ctx, `DELETE FROM dns_accounts WHERE id = ?`, id)
	if err != nil {
		return err
	}
	if n, _ := res.RowsAffected(); n == 0 {
		return ErrNotFound
	}
	return nil
}

// --- Certificates ---

func (s *Store) CreateCertificate(ctx context.Context, c *Certificate) (*Certificate, error) {
	now := time.Now().UTC()
	nowStr := now.Format(time.RFC3339)
	domBytes, _ := json.Marshal(c.Domains)
	autoInt := 0
	if c.AutoRenew {
		autoInt = 1
	}
	res, err := s.db.ExecContext(ctx,
		`INSERT INTO certificates (
			name, domains, source, challenge_type, dns_account_id, acme_email, acme_directory, acct_key_enc,
			cert_path, key_path, issuer, not_before, not_after, auto_renew, last_renew_status, last_renew_error, created_at, updated_at
		) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)`,
		c.Name, string(domBytes), c.Source, c.ChallengeType, c.DNSAccountID, c.ACMEEmail, c.ACMEDirectory, c.AcctKeyEnc,
		c.CertPath, c.KeyPath, c.Issuer, c.NotBefore.UTC().Format(time.RFC3339), c.NotAfter.UTC().Format(time.RFC3339),
		autoInt, c.LastRenewStatus, c.LastRenewError, nowStr, nowStr)
	if err != nil {
		return nil, err
	}
	id, err := res.LastInsertId()
	if err != nil {
		return nil, err
	}
	out := *c
	out.ID = id
	out.CreatedAt = now
	out.UpdatedAt = now
	return &out, nil
}

func (s *Store) UpdateCertificateFilesAndValidity(ctx context.Context, c *Certificate) error {
	nowStr := time.Now().UTC().Format(time.RFC3339)
	autoInt := 0
	if c.AutoRenew {
		autoInt = 1
	}
	_, err := s.db.ExecContext(ctx,
		`UPDATE certificates SET
			cert_path = ?, key_path = ?, issuer = ?, not_before = ?, not_after = ?,
			auto_renew = ?, last_renew_status = ?, last_renew_error = ?, updated_at = ?
		 WHERE id = ?`,
		c.CertPath, c.KeyPath, c.Issuer, c.NotBefore.UTC().Format(time.RFC3339), c.NotAfter.UTC().Format(time.RFC3339),
		autoInt, c.LastRenewStatus, c.LastRenewError, nowStr, c.ID)
	return err
}

func (s *Store) GetCertificate(ctx context.Context, id int64) (*Certificate, error) {
	row := s.db.QueryRowContext(ctx,
		`SELECT id, name, domains, source, challenge_type, dns_account_id, acme_email, acme_directory, acct_key_enc,
		        cert_path, key_path, issuer, not_before, not_after, auto_renew, last_renew_status, last_renew_error, created_at, updated_at
		 FROM certificates WHERE id = ?`, id)
	return scanCert(row)
}

func (s *Store) ListCertificates(ctx context.Context) ([]Certificate, error) {
	rows, err := s.db.QueryContext(ctx,
		`SELECT id, name, domains, source, challenge_type, dns_account_id, acme_email, acme_directory, acct_key_enc,
		        cert_path, key_path, issuer, not_before, not_after, auto_renew, last_renew_status, last_renew_error, created_at, updated_at
		 FROM certificates ORDER BY id DESC`)
	if err != nil {
		return nil, err
	}
	defer rows.Close()

	var list []Certificate
	for rows.Next() {
		c, err := scanCertRows(rows)
		if err != nil {
			return nil, err
		}
		list = append(list, *c)
	}
	return list, rows.Err()
}

func (s *Store) DeleteCertificate(ctx context.Context, id int64) error {
	res, err := s.db.ExecContext(ctx, `DELETE FROM certificates WHERE id = ?`, id)
	if err != nil {
		return err
	}
	if n, _ := res.RowsAffected(); n == 0 {
		return ErrNotFound
	}
	return nil
}

func scanCert(row *sql.Row) (*Certificate, error) {
	var c Certificate
	var domJSON, nbStr, naStr, createdStr, updatedStr string
	var autoInt int
	err := row.Scan(
		&c.ID, &c.Name, &domJSON, &c.Source, &c.ChallengeType, &c.DNSAccountID, &c.ACMEEmail, &c.ACMEDirectory, &c.AcctKeyEnc,
		&c.CertPath, &c.KeyPath, &c.Issuer, &nbStr, &naStr, &autoInt, &c.LastRenewStatus, &c.LastRenewError, &createdStr, &updatedStr,
	)
	if errors.Is(err, sql.ErrNoRows) {
		return nil, ErrNotFound
	}
	if err != nil {
		return nil, err
	}
	_ = json.Unmarshal([]byte(domJSON), &c.Domains)
	c.AutoRenew = autoInt != 0
	c.NotBefore, _ = time.Parse(time.RFC3339, nbStr)
	c.NotAfter, _ = time.Parse(time.RFC3339, naStr)
	c.CreatedAt, _ = time.Parse(time.RFC3339, createdStr)
	c.UpdatedAt, _ = time.Parse(time.RFC3339, updatedStr)
	return &c, nil
}

func scanCertRows(rows *sql.Rows) (*Certificate, error) {
	var c Certificate
	var domJSON, nbStr, naStr, createdStr, updatedStr string
	var autoInt int
	if err := rows.Scan(
		&c.ID, &c.Name, &domJSON, &c.Source, &c.ChallengeType, &c.DNSAccountID, &c.ACMEEmail, &c.ACMEDirectory, &c.AcctKeyEnc,
		&c.CertPath, &c.KeyPath, &c.Issuer, &nbStr, &naStr, &autoInt, &c.LastRenewStatus, &c.LastRenewError, &createdStr, &updatedStr,
	); err != nil {
		return nil, err
	}
	_ = json.Unmarshal([]byte(domJSON), &c.Domains)
	c.AutoRenew = autoInt != 0
	c.NotBefore, _ = time.Parse(time.RFC3339, nbStr)
	c.NotAfter, _ = time.Parse(time.RFC3339, naStr)
	c.CreatedAt, _ = time.Parse(time.RFC3339, createdStr)
	c.UpdatedAt, _ = time.Parse(time.RFC3339, updatedStr)
	return &c, nil
}

// --- Websites ---

func (s *Store) CreateSite(ctx context.Context, site *Site) (*Site, error) {
	now := time.Now().UTC()
	nowStr := now.Format(time.RFC3339)
	domJSON, _ := json.Marshal(site.Domains)
	wdirsJSON, _ := json.Marshal(site.WritableDirs)
	if site.WritableDirs == nil {
		wdirsJSON = []byte("[]")
	}
	if site.FPMMaxChildren <= 0 {
		site.FPMMaxChildren = 10
	}
	res, err := s.db.ExecContext(ctx,
		`INSERT INTO sites (
			name, domains, site_type, root_dir, proxy_upstream, php_version, site_user, writable_dirs, fpm_max_children,
			app_port, app_runtime, python_runtime, app_entry, app_args, app_env,
			cert_id, force_https, http2_enabled, gzip_enabled, index_files, custom_config, raw_web_config, raw_service_unit, enabled, created_at, updated_at
		) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)`,
		site.Name, string(domJSON), site.SiteType, site.RootDir, site.ProxyUpstream, site.PHPVersion, site.SiteUser,
		string(wdirsJSON), site.FPMMaxChildren,
		site.AppPort, site.AppRuntime, site.PythonRuntime, site.AppEntry, site.AppArgs, site.AppEnv,
		site.CertID, boolInt(site.ForceHTTPS), boolInt(site.HTTP2Enabled), boolInt(site.GzipEnabled),
		site.IndexFiles, site.CustomConfig, site.RawWebConfig, site.RawServiceUnit, boolInt(site.Enabled), nowStr, nowStr)
	if err != nil {
		return nil, err
	}
	id, err := res.LastInsertId()
	if err != nil {
		return nil, err
	}
	out := *site
	out.ID = id
	out.CreatedAt = now
	out.UpdatedAt = now
	return &out, nil
}

func (s *Store) UpdateSite(ctx context.Context, site *Site) error {
	nowStr := time.Now().UTC().Format(time.RFC3339)
	domJSON, _ := json.Marshal(site.Domains)
	wdirsJSON, _ := json.Marshal(site.WritableDirs)
	if site.WritableDirs == nil {
		wdirsJSON = []byte("[]")
	}
	if site.FPMMaxChildren <= 0 {
		site.FPMMaxChildren = 10
	}
	res, err := s.db.ExecContext(ctx,
		`UPDATE sites SET
			name = ?, domains = ?, site_type = ?, root_dir = ?, proxy_upstream = ?, php_version = ?, site_user = ?,
			writable_dirs = ?, fpm_max_children = ?,
			app_port = ?, app_runtime = ?, python_runtime = ?, app_entry = ?, app_args = ?, app_env = ?,
			cert_id = ?, force_https = ?, http2_enabled = ?, gzip_enabled = ?, index_files = ?, custom_config = ?, raw_web_config = ?, raw_service_unit = ?, enabled = ?, updated_at = ?
		 WHERE id = ?`,
		site.Name, string(domJSON), site.SiteType, site.RootDir, site.ProxyUpstream, site.PHPVersion, site.SiteUser,
		string(wdirsJSON), site.FPMMaxChildren,
		site.AppPort, site.AppRuntime, site.PythonRuntime, site.AppEntry, site.AppArgs, site.AppEnv,
		site.CertID, boolInt(site.ForceHTTPS), boolInt(site.HTTP2Enabled), boolInt(site.GzipEnabled),
		site.IndexFiles, site.CustomConfig, site.RawWebConfig, site.RawServiceUnit, boolInt(site.Enabled), nowStr, site.ID)
	if err != nil {
		return err
	}
	if n, _ := res.RowsAffected(); n == 0 {
		return ErrNotFound
	}
	return nil
}

func (s *Store) DeleteSite(ctx context.Context, id int64) error {
	res, err := s.db.ExecContext(ctx, `DELETE FROM sites WHERE id = ?`, id)
	if err != nil {
		return err
	}
	if n, _ := res.RowsAffected(); n == 0 {
		return ErrNotFound
	}
	return nil
}

func (s *Store) GetSite(ctx context.Context, id int64) (*Site, error) {
	row := s.db.QueryRowContext(ctx,
		`SELECT id, name, domains, site_type, root_dir, proxy_upstream, php_version, site_user, writable_dirs, fpm_max_children,
		        app_port, app_runtime, python_runtime, app_entry, app_args, app_env,
		        cert_id, force_https, http2_enabled, gzip_enabled, index_files, custom_config, raw_web_config, raw_service_unit, enabled, created_at, updated_at
		 FROM sites WHERE id = ?`, id)
	return scanSite(row)
}

func (s *Store) ListSites(ctx context.Context) ([]Site, error) {
	rows, err := s.db.QueryContext(ctx,
		`SELECT id, name, domains, site_type, root_dir, proxy_upstream, php_version, site_user, writable_dirs, fpm_max_children,
		        app_port, app_runtime, python_runtime, app_entry, app_args, app_env,
		        cert_id, force_https, http2_enabled, gzip_enabled, index_files, custom_config, raw_web_config, raw_service_unit, enabled, created_at, updated_at
		 FROM sites ORDER BY id DESC`)
	if err != nil {
		return nil, err
	}
	defer rows.Close()

	var list []Site
	for rows.Next() {
		var site Site
		var domJSON, wdirsJSON, createdStr, updatedStr string
		var fHTTPS, h2, gz, en int
		if err := rows.Scan(
			&site.ID, &site.Name, &domJSON, &site.SiteType, &site.RootDir, &site.ProxyUpstream, &site.PHPVersion, &site.SiteUser,
			&wdirsJSON, &site.FPMMaxChildren,
			&site.AppPort, &site.AppRuntime, &site.PythonRuntime, &site.AppEntry, &site.AppArgs, &site.AppEnv,
			&site.CertID, &fHTTPS, &h2, &gz, &site.IndexFiles, &site.CustomConfig, &site.RawWebConfig, &site.RawServiceUnit, &en, &createdStr, &updatedStr,
		); err != nil {
			return nil, err
		}
		_ = json.Unmarshal([]byte(domJSON), &site.Domains)
		_ = json.Unmarshal([]byte(wdirsJSON), &site.WritableDirs)
		site.ForceHTTPS = fHTTPS != 0
		site.HTTP2Enabled = h2 != 0
		site.GzipEnabled = gz != 0
		site.Enabled = en != 0
		site.CreatedAt, _ = time.Parse(time.RFC3339, createdStr)
		site.UpdatedAt, _ = time.Parse(time.RFC3339, updatedStr)
		list = append(list, site)
	}
	return list, rows.Err()
}

func (s *Store) CountSitesUsingCert(ctx context.Context, certID int64) (int, error) {
	var n int
	err := s.db.QueryRowContext(ctx, `SELECT COUNT(*) FROM sites WHERE cert_id = ?`, certID).Scan(&n)
	return n, err
}

func scanSite(row *sql.Row) (*Site, error) {
	var site Site
	var domJSON, wdirsJSON, createdStr, updatedStr string
	var fHTTPS, h2, gz, en int
	err := row.Scan(
		&site.ID, &site.Name, &domJSON, &site.SiteType, &site.RootDir, &site.ProxyUpstream, &site.PHPVersion, &site.SiteUser,
		&wdirsJSON, &site.FPMMaxChildren,
		&site.AppPort, &site.AppRuntime, &site.PythonRuntime, &site.AppEntry, &site.AppArgs, &site.AppEnv,
		&site.CertID, &fHTTPS, &h2, &gz, &site.IndexFiles, &site.CustomConfig, &site.RawWebConfig, &site.RawServiceUnit, &en, &createdStr, &updatedStr,
	)
	if errors.Is(err, sql.ErrNoRows) {
		return nil, ErrNotFound
	}
	if err != nil {
		return nil, err
	}
	_ = json.Unmarshal([]byte(domJSON), &site.Domains)
	_ = json.Unmarshal([]byte(wdirsJSON), &site.WritableDirs)
	site.ForceHTTPS = fHTTPS != 0
	site.HTTP2Enabled = h2 != 0
	site.GzipEnabled = gz != 0
	site.Enabled = en != 0
	site.CreatedAt, _ = time.Parse(time.RFC3339, createdStr)
	site.UpdatedAt, _ = time.Parse(time.RFC3339, updatedStr)
	return &site, nil
}

func boolInt(b bool) int {
	if b {
		return 1
	}
	return 0
}
