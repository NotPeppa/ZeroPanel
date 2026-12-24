package store

import (
	"context"
	"crypto/x509"
	"database/sql"
	"encoding/json"
	"encoding/pem"
	"errors"
	"os"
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
	SyncSourceKey   string    `json:"sync_source_key,omitempty"`
	CreatedAt       time.Time `json:"created_at"`
	UpdatedAt       time.Time `json:"updated_at"`
}

type CertSyncTarget struct {
	CertID       int64  `json:"cert_id"`
	NodeID       string `json:"node_id"`
	AutoSync     bool   `json:"auto_sync"`
	RemoteCertID int64  `json:"remote_cert_id"`
	LastStatus   string `json:"last_status"`
	LastError    string `json:"last_error"`
	LastSyncedAt string `json:"last_synced_at"`
	UpdatedAt    string `json:"updated_at"`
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
			cert_path, key_path, issuer, not_before, not_after, auto_renew, last_renew_status, last_renew_error, sync_source_key, created_at, updated_at
		) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)`,
		c.Name, string(domBytes), c.Source, c.ChallengeType, c.DNSAccountID, c.ACMEEmail, c.ACMEDirectory, c.AcctKeyEnc,
		c.CertPath, c.KeyPath, c.Issuer, c.NotBefore.UTC().Format(time.RFC3339), c.NotAfter.UTC().Format(time.RFC3339),
		autoInt, c.LastRenewStatus, c.LastRenewError, c.SyncSourceKey, nowStr, nowStr)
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

func (s *Store) UpdateCertificateContent(ctx context.Context, c *Certificate) error {
	nowStr := time.Now().UTC().Format(time.RFC3339)
	domBytes, _ := json.Marshal(c.Domains)
	_, err := s.db.ExecContext(ctx,
		`UPDATE certificates SET
			name = ?, domains = ?, cert_path = ?, key_path = ?, issuer = ?,
			not_before = ?, not_after = ?, updated_at = ?
		 WHERE id = ?`,
		c.Name, string(domBytes), c.CertPath, c.KeyPath, c.Issuer,
		c.NotBefore.UTC().Format(time.RFC3339), c.NotAfter.UTC().Format(time.RFC3339), nowStr, c.ID)
	return err
}

func (s *Store) GetCertificate(ctx context.Context, id int64) (*Certificate, error) {
	row := s.db.QueryRowContext(ctx,
		`SELECT id, name, domains, source, challenge_type, dns_account_id, acme_email, acme_directory, acct_key_enc,
		        cert_path, key_path, issuer, not_before, not_after, auto_renew, last_renew_status, last_renew_error, sync_source_key, created_at, updated_at
		 FROM certificates WHERE id = ?`, id)
	c, err := scanCert(row)
	if err != nil {
		return nil, err
	}
	_, _ = s.SyncCertificateFromDisk(ctx, c)
	return c, nil
}

func (s *Store) GetCertificateBySyncSourceKey(ctx context.Context, syncSourceKey string) (*Certificate, error) {
	syncSourceKey = strings.TrimSpace(syncSourceKey)
	if syncSourceKey == "" {
		return nil, ErrNotFound
	}
	row := s.db.QueryRowContext(ctx,
		`SELECT id, name, domains, source, challenge_type, dns_account_id, acme_email, acme_directory, acct_key_enc,
		        cert_path, key_path, issuer, not_before, not_after, auto_renew, last_renew_status, last_renew_error, sync_source_key, created_at, updated_at
		 FROM certificates WHERE sync_source_key = ? LIMIT 1`, syncSourceKey)
	c, err := scanCert(row)
	if err != nil {
		return nil, err
	}
	_, _ = s.SyncCertificateFromDisk(ctx, c)
	return c, nil
}

func (s *Store) ListCertificates(ctx context.Context) ([]Certificate, error) {
	rows, err := s.db.QueryContext(ctx,
		`SELECT id, name, domains, source, challenge_type, dns_account_id, acme_email, acme_directory, acct_key_enc,
		        cert_path, key_path, issuer, not_before, not_after, auto_renew, last_renew_status, last_renew_error, sync_source_key, created_at, updated_at
		 FROM certificates ORDER BY id DESC`)
	if err != nil {
		return nil, err
	}

	var list []Certificate
	for rows.Next() {
		c, err := scanCertRows(rows)
		if err != nil {
			_ = rows.Close()
			return nil, err
		}
		list = append(list, *c)
	}
	if err := rows.Err(); err != nil {
		_ = rows.Close()
		return nil, err
	}
	// Close rows before SyncCertificateFromDisk runs any UPDATE on the single-connection SQLite pool.
	_ = rows.Close()

	for i := range list {
		_, _ = s.SyncCertificateFromDisk(ctx, &list[i])
	}
	return list, nil
}

// SyncCertificateFromDisk re-parses the PEM certificate at c.CertPath (when present on disk)
// and updates both c and the persisted SQLite record if validity, issuer, or SAN domains changed.
func (s *Store) SyncCertificateFromDisk(ctx context.Context, c *Certificate) (bool, error) {
	if c == nil || strings.TrimSpace(c.CertPath) == "" {
		return false, nil
	}
	info, err := os.Stat(c.CertPath)
	if err != nil || info.IsDir() || info.Size() <= 0 || info.Size() > 1<<20 {
		return false, nil
	}
	certPEM, err := os.ReadFile(c.CertPath)
	if err != nil {
		return false, nil
	}
	leaf, err := parseLeafCertFromPEM(certPEM)
	if err != nil {
		return false, nil
	}

	nb := leaf.NotBefore.UTC().Truncate(time.Second)
	na := leaf.NotAfter.UTC().Truncate(time.Second)
	dbNB := c.NotBefore.UTC().Truncate(time.Second)
	dbNA := c.NotAfter.UTC().Truncate(time.Second)

	issuer := extractCertIssuer(leaf, c.Issuer)
	domains := extractCertDomains(leaf)
	if len(domains) == 0 {
		domains = c.Domains
	}

	domainsChanged := !equalDomainsFold(c.Domains, domains)
	if dbNB.Equal(nb) && dbNA.Equal(na) && c.Issuer == issuer && !domainsChanged {
		return false, nil
	}

	now := time.Now().UTC().Truncate(time.Second)
	c.NotBefore = nb
	c.NotAfter = na
	c.Issuer = issuer
	if domainsChanged {
		c.Domains = domains
	}
	c.UpdatedAt = now

	domBytes, _ := json.Marshal(c.Domains)
	_, err = s.db.ExecContext(ctx,
		`UPDATE certificates SET domains = ?, issuer = ?, not_before = ?, not_after = ?, updated_at = ? WHERE id = ?`,
		string(domBytes), c.Issuer, nb.Format(time.RFC3339), na.Format(time.RFC3339), now.Format(time.RFC3339), c.ID)
	if err != nil {
		return false, err
	}
	return true, nil
}

func parseLeafCertFromPEM(certPEM []byte) (*x509.Certificate, error) {
	var firstCert *x509.Certificate
	rest := certPEM
	for len(rest) > 0 {
		var block *pem.Block
		block, rest = pem.Decode(rest)
		if block == nil {
			break
		}
		if block.Type != "CERTIFICATE" {
			continue
		}
		parsed, err := x509.ParseCertificate(block.Bytes)
		if err != nil {
			if firstCert != nil {
				return firstCert, nil
			}
			return nil, err
		}
		if !parsed.IsCA {
			return parsed, nil
		}
		if firstCert == nil {
			firstCert = parsed
		}
	}
	if firstCert != nil {
		return firstCert, nil
	}
	return nil, errors.New("no X.509 certificate PEM block found")
}

func extractCertIssuer(leaf *x509.Certificate, fallback string) string {
	if len(leaf.Issuer.Organization) > 0 && leaf.Issuer.Organization[0] == "ZeroPanel Self-Signed" {
		return "ZeroPanel Self-Signed"
	}
	issuer := strings.TrimSpace(leaf.Issuer.CommonName)
	if issuer == "" && len(leaf.Issuer.Organization) > 0 {
		issuer = strings.TrimSpace(leaf.Issuer.Organization[0])
	}
	if issuer == "" {
		if fallback != "" {
			return fallback
		}
		return "Custom"
	}
	return issuer
}

func extractCertDomains(leaf *x509.Certificate) []string {
	seen := make(map[string]bool)
	var domains []string
	for _, d := range leaf.DNSNames {
		d = strings.TrimSpace(d)
		key := strings.ToLower(d)
		if d != "" && !seen[key] {
			seen[key] = true
			domains = append(domains, d)
		}
	}
	if len(domains) == 0 {
		if cn := strings.TrimSpace(leaf.Subject.CommonName); cn != "" {
			domains = append(domains, cn)
		}
	}
	if len(domains) == 0 {
		for _, ip := range leaf.IPAddresses {
			s := ip.String()
			if s != "" && !seen[s] {
				seen[s] = true
				domains = append(domains, s)
			}
		}
	}
	return domains
}

func equalDomainsFold(a, b []string) bool {
	if len(a) != len(b) {
		return false
	}
	for i := range a {
		if !strings.EqualFold(strings.TrimSpace(a[i]), strings.TrimSpace(b[i])) {
			return false
		}
	}
	return true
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
		&c.CertPath, &c.KeyPath, &c.Issuer, &nbStr, &naStr, &autoInt, &c.LastRenewStatus, &c.LastRenewError, &c.SyncSourceKey, &createdStr, &updatedStr,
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
		&c.CertPath, &c.KeyPath, &c.Issuer, &nbStr, &naStr, &autoInt, &c.LastRenewStatus, &c.LastRenewError, &c.SyncSourceKey, &createdStr, &updatedStr,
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

// --- Certificate Sync Targets (Master -> Agent distribution) ---

func (s *Store) ListCertSyncTargets(ctx context.Context, certID int64) ([]CertSyncTarget, error) {
	rows, err := s.db.QueryContext(ctx,
		`SELECT cert_id, node_id, auto_sync, remote_cert_id, last_status, last_error, last_synced_at, updated_at
		 FROM cert_sync_targets WHERE cert_id = ? ORDER BY node_id ASC`, certID)
	if err != nil {
		return nil, err
	}
	defer rows.Close()

	var out []CertSyncTarget
	for rows.Next() {
		var t CertSyncTarget
		var autoInt int
		if err := rows.Scan(&t.CertID, &t.NodeID, &autoInt, &t.RemoteCertID, &t.LastStatus, &t.LastError, &t.LastSyncedAt, &t.UpdatedAt); err != nil {
			return nil, err
		}
		t.AutoSync = autoInt != 0
		out = append(out, t)
	}
	return out, rows.Err()
}

func (s *Store) ListAllCertSyncTargets(ctx context.Context) (map[int64][]CertSyncTarget, error) {
	rows, err := s.db.QueryContext(ctx,
		`SELECT cert_id, node_id, auto_sync, remote_cert_id, last_status, last_error, last_synced_at, updated_at
		 FROM cert_sync_targets ORDER BY cert_id ASC, node_id ASC`)
	if err != nil {
		return nil, err
	}
	defer rows.Close()

	out := make(map[int64][]CertSyncTarget)
	for rows.Next() {
		var t CertSyncTarget
		var autoInt int
		if err := rows.Scan(&t.CertID, &t.NodeID, &autoInt, &t.RemoteCertID, &t.LastStatus, &t.LastError, &t.LastSyncedAt, &t.UpdatedAt); err != nil {
			return nil, err
		}
		t.AutoSync = autoInt != 0
		out[t.CertID] = append(out[t.CertID], t)
	}
	return out, rows.Err()
}

func (s *Store) SetCertSyncTargets(ctx context.Context, certID int64, nodeIDs []string, autoSync bool) error {
	nowStr := time.Now().UTC().Format(time.RFC3339)
	autoInt := boolInt(autoSync)

	seen := make(map[string]bool)
	cleaned := make([]string, 0, len(nodeIDs))
	for _, id := range nodeIDs {
		id = strings.TrimSpace(id)
		if id == "" || id == "local" || seen[id] {
			continue
		}
		seen[id] = true
		cleaned = append(cleaned, id)
	}

	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		return err
	}
	defer func() { _ = tx.Rollback() }()

	if len(cleaned) == 0 {
		if _, err := tx.ExecContext(ctx, `DELETE FROM cert_sync_targets WHERE cert_id = ?`, certID); err != nil {
			return err
		}
		return tx.Commit()
	}

	// Remove targets no longer selected
	placeholders := make([]string, len(cleaned))
	delArgs := make([]any, 0, len(cleaned)+1)
	delArgs = append(delArgs, certID)
	for i, id := range cleaned {
		placeholders[i] = "?"
		delArgs = append(delArgs, id)
	}
	if _, err := tx.ExecContext(ctx,
		`DELETE FROM cert_sync_targets WHERE cert_id = ? AND node_id NOT IN (`+strings.Join(placeholders, ",")+`)`,
		delArgs...); err != nil {
		return err
	}

	// Upsert selected targets while preserving previous sync history
	for _, nid := range cleaned {
		if _, err := tx.ExecContext(ctx,
			`INSERT INTO cert_sync_targets (cert_id, node_id, auto_sync, remote_cert_id, last_status, last_error, last_synced_at, updated_at)
			 VALUES (?, ?, ?, 0, '', '', '', ?)
			 ON CONFLICT(cert_id, node_id) DO UPDATE SET auto_sync = excluded.auto_sync, updated_at = excluded.updated_at`,
			certID, nid, autoInt, nowStr); err != nil {
			return err
		}
	}
	return tx.Commit()
}

func (s *Store) UpsertCertSyncTargetResult(ctx context.Context, certID int64, nodeID string, autoSync *bool, remoteCertID int64, status, errMsg string) error {
	nodeID = strings.TrimSpace(nodeID)
	if nodeID == "" || nodeID == "local" {
		return nil
	}
	nowStr := time.Now().UTC().Format(time.RFC3339)
	syncedAt := ""
	if status == "success" {
		syncedAt = nowStr
	}

	autoInt := 1
	updateAuto := false
	if autoSync != nil {
		autoInt = boolInt(*autoSync)
		updateAuto = true
	}

	if updateAuto {
		_, err := s.db.ExecContext(ctx,
			`INSERT INTO cert_sync_targets (cert_id, node_id, auto_sync, remote_cert_id, last_status, last_error, last_synced_at, updated_at)
			 VALUES (?, ?, ?, ?, ?, ?, ?, ?)
			 ON CONFLICT(cert_id, node_id) DO UPDATE SET
			   auto_sync = excluded.auto_sync,
			   remote_cert_id = CASE WHEN excluded.remote_cert_id > 0 THEN excluded.remote_cert_id ELSE cert_sync_targets.remote_cert_id END,
			   last_status = excluded.last_status,
			   last_error = excluded.last_error,
			   last_synced_at = CASE WHEN excluded.last_synced_at != '' THEN excluded.last_synced_at ELSE cert_sync_targets.last_synced_at END,
			   updated_at = excluded.updated_at`,
			certID, nodeID, autoInt, remoteCertID, status, errMsg, syncedAt, nowStr)
		return err
	}

	_, err := s.db.ExecContext(ctx,
		`INSERT INTO cert_sync_targets (cert_id, node_id, auto_sync, remote_cert_id, last_status, last_error, last_synced_at, updated_at)
		 VALUES (?, ?, 0, ?, ?, ?, ?, ?)
		 ON CONFLICT(cert_id, node_id) DO UPDATE SET
		   remote_cert_id = CASE WHEN excluded.remote_cert_id > 0 THEN excluded.remote_cert_id ELSE cert_sync_targets.remote_cert_id END,
		   last_status = excluded.last_status,
		   last_error = excluded.last_error,
		   last_synced_at = CASE WHEN excluded.last_synced_at != '' THEN excluded.last_synced_at ELSE cert_sync_targets.last_synced_at END,
		   updated_at = excluded.updated_at`,
		certID, nodeID, remoteCertID, status, errMsg, syncedAt, nowStr)
	return err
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
