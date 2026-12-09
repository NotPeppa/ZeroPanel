package store

import (
	"context"
	"database/sql"
	"embed"
	"errors"
	"fmt"
	"io/fs"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"time"

	_ "modernc.org/sqlite"
)

//go:embed migrations/*.sql
var migrationsFS embed.FS

var ErrNotFound = errors.New("record not found")

type Store struct {
	db   *sql.DB
	path string
}

type User struct {
	ID            int64
	Username      string
	PasswordHash  string
	TOTPSecret    string
	TOTPEnabled   bool
	RecoveryCodes string
	CreatedAt     time.Time
	UpdatedAt     time.Time
}

type Session struct {
	ID           string
	TokenHash    string
	CSRFToken    string
	UserID       int64
	Username     string
	IP           string
	UserAgent    string
	CreatedAt    time.Time
	LastSeenAt   time.Time
	ExpiresAt    time.Time
	ReverifiedAt *time.Time
}

type AuditEntry struct {
	ID        int64     `json:"id"`
	Actor     string    `json:"actor"`
	IP        string    `json:"ip"`
	Action    string    `json:"action"`
	Target    string    `json:"target"`
	Result    string    `json:"result"`
	Detail    string    `json:"detail"`
	CreatedAt time.Time `json:"created_at"`
}

type APIKey struct {
	ID         int64      `json:"id"`
	Name       string     `json:"name"`
	KeyHash    string     `json:"-"`
	Scopes     string     `json:"scopes"`
	UserID     int64      `json:"user_id"`
	ExpiresAt  *time.Time `json:"expires_at,omitempty"`
	CreatedAt  time.Time  `json:"created_at"`
	LastUsedAt *time.Time `json:"last_used_at,omitempty"`
}

type MetricPoint struct {
	TS          int64   `json:"ts"`
	CPUPercent  float64 `json:"cpu_percent"`
	Load1       float64 `json:"load1"`
	MemUsed     uint64  `json:"mem_used"`
	MemTotal    uint64  `json:"mem_total"`
	MemPercent  float64 `json:"mem_percent"`
	DiskUsed    uint64  `json:"disk_used"`
	DiskTotal   uint64  `json:"disk_total"`
	DiskPercent float64 `json:"disk_percent"`
	NetRxBps    uint64  `json:"net_rx_bps"`
	NetTxBps    uint64  `json:"net_tx_bps"`
}

func Open(dbPath string) (*Store, error) {
	dir := filepath.Dir(dbPath)
	if err := os.MkdirAll(dir, 0o700); err != nil {
		return nil, fmt.Errorf("create db dir: %w", err)
	}

	existed := false
	if st, err := os.Stat(dbPath); err == nil && st.Size() > 0 {
		existed = true
	} else if os.IsNotExist(err) {
		// Pre-create panel.db with strict 0600 permissions before SQLite opens it so WAL/SHM inherit tighter exposure bounds.
		if f, cErr := os.OpenFile(dbPath, os.O_CREATE|os.O_EXCL|os.O_RDWR, 0o600); cErr == nil {
			_ = f.Close()
		}
	}

	dsn := fmt.Sprintf("file:%s?_pragma=busy_timeout(5000)&_pragma=journal_mode(WAL)&_pragma=foreign_keys(ON)&_pragma=synchronous(NORMAL)", dbPath)
	db, err := sql.Open("sqlite", dsn)
	if err != nil {
		return nil, fmt.Errorf("open sqlite: %w", err)
	}
	db.SetMaxOpenConns(1) // Serialize writers safely across routines while WAL allows concurrent reads

	if err := db.Ping(); err != nil {
		_ = db.Close()
		return nil, fmt.Errorf("ping sqlite: %w", err)
	}
	_ = os.Chmod(dbPath, 0o600)
	_ = os.Chmod(dbPath+"-wal", 0o600)
	_ = os.Chmod(dbPath+"-shm", 0o600)

	s := &Store{db: db, path: dbPath}
	if err := s.migrate(existed); err != nil {
		_ = db.Close()
		return nil, err
	}
	return s, nil
}

func (s *Store) Close() error {
	return s.db.Close()
}

// CloseAndReplace flushes WAL, closes the active SQLite handle, runs replaceFn to swap panel.db on disk, and reopens it cleanly.
func (s *Store) CloseAndReplace(replaceFn func() error) error {
	if s.db != nil {
		_, _ = s.db.Exec("PRAGMA wal_checkpoint(TRUNCATE)")
		_ = s.db.Close()
	}
	runErr := replaceFn()
	reopened, openErr := Open(s.path)
	if openErr != nil {
		return openErr
	}
	s.db = reopened.db
	return runErr
}

func (s *Store) DB() *sql.DB {
	return s.db
}

func (s *Store) VacuumInto(destPath string) error {
	if err := os.MkdirAll(filepath.Dir(destPath), 0o700); err != nil {
		return err
	}
	_ = os.Remove(destPath)
	escaped := strings.ReplaceAll(destPath, "'", "''")
	if _, err := s.db.Exec(fmt.Sprintf("VACUUM INTO '%s'", escaped)); err != nil {
		return fmt.Errorf("vacuum into %s: %w", destPath, err)
	}
	_ = os.Chmod(destPath, 0o600)
	return nil
}

func (s *Store) IntegrityCheck(ctx context.Context) error {
	var result string
	if err := s.db.QueryRowContext(ctx, "PRAGMA integrity_check").Scan(&result); err != nil {
		return err
	}
	if result != "ok" {
		return fmt.Errorf("sqlite integrity_check failed: %s", result)
	}
	return nil
}

func (s *Store) migrate(existedBeforeOpen bool) error {
	_, err := s.db.Exec(`CREATE TABLE IF NOT EXISTS schema_migrations (
		version    TEXT PRIMARY KEY,
		applied_at TEXT NOT NULL
	)`)
	if err != nil {
		return fmt.Errorf("init schema_migrations: %w", err)
	}

	entries, err := fs.ReadDir(migrationsFS, "migrations")
	if err != nil {
		return fmt.Errorf("read migrations: %w", err)
	}
	var names []string
	for _, e := range entries {
		if !e.IsDir() && strings.HasSuffix(e.Name(), ".sql") {
			names = append(names, e.Name())
		}
	}
	sort.Strings(names)

	applied := make(map[string]bool)
	rows, err := s.db.Query("SELECT version FROM schema_migrations")
	if err != nil {
		return err
	}
	for rows.Next() {
		var v string
		if err := rows.Scan(&v); err != nil {
			_ = rows.Close()
			return err
		}
		applied[v] = true
	}
	_ = rows.Close()

	var pending []string
	for _, name := range names {
		if !applied[name] {
			pending = append(pending, name)
		}
	}
	if len(pending) == 0 {
		return s.reconcilePreReleaseSchema()
	}

	// Backup existing non-empty database before applying new migrations (§13).
	if existedBeforeOpen && len(applied) > 0 {
		backupDir := filepath.Join(filepath.Dir(s.path), "backups")
		backupFile := filepath.Join(backupDir, fmt.Sprintf("panel.pre-migrate-%s.db", time.Now().UTC().Format("20060102T150405Z")))
		if err := s.VacuumInto(backupFile); err != nil {
			return fmt.Errorf("pre-migration backup failed: %w", err)
		}
	}

	for _, name := range pending {
		sqlBytes, err := migrationsFS.ReadFile("migrations/" + name)
		if err != nil {
			return err
		}
		tx, err := s.db.Begin()
		if err != nil {
			return err
		}
		if _, err := tx.Exec(string(sqlBytes)); err != nil {
			_ = tx.Rollback()
			return fmt.Errorf("apply migration %s: %w", name, err)
		}
		if _, err := tx.Exec("INSERT INTO schema_migrations (version, applied_at) VALUES (?, ?)",
			name, time.Now().UTC().Format(time.RFC3339)); err != nil {
			_ = tx.Rollback()
			return fmt.Errorf("record migration %s: %w", name, err)
		}
		if err := tx.Commit(); err != nil {
			return err
		}
	}

	// Mark any leftover running tasks from a previous crash as interrupted (§12.1).
	_, _ = s.db.Exec("UPDATE tasks SET status = 'interrupted', updated_at = ? WHERE status = 'running'",
		time.Now().UTC().Format(time.RFC3339))

	return s.reconcilePreReleaseSchema()
}

// reconcilePreReleaseSchema keeps existing pre-release dev databases in sync with 0001_init.sql without extra migration files.
func (s *Store) reconcilePreReleaseSchema() error {
	_, _ = s.db.Exec(`CREATE TABLE IF NOT EXISTS compose_projects (
		id          INTEGER PRIMARY KEY AUTOINCREMENT,
		name        TEXT NOT NULL UNIQUE,
		dir_path    TEXT NOT NULL,
		compose_yml TEXT NOT NULL,
		env_content TEXT NOT NULL DEFAULT '',
		remark      TEXT NOT NULL DEFAULT '',
		auto_start  INTEGER NOT NULL DEFAULT 1,
		created_at  TEXT NOT NULL,
		updated_at  TEXT NOT NULL
	)`)

	_, _ = s.db.Exec(`CREATE TABLE IF NOT EXISTS notify_channels (
		id           INTEGER PRIMARY KEY AUTOINCREMENT,
		name         TEXT NOT NULL,
		type         TEXT NOT NULL,
		enabled      INTEGER NOT NULL DEFAULT 1,
		config_json  TEXT NOT NULL DEFAULT '{}',
		secrets_enc  TEXT NOT NULL DEFAULT '',
		events_json  TEXT NOT NULL DEFAULT '["*"]',
		last_status  TEXT NOT NULL DEFAULT '',
		last_error   TEXT NOT NULL DEFAULT '',
		last_sent_at TEXT NOT NULL DEFAULT '',
		created_at   TEXT NOT NULL,
		updated_at   TEXT NOT NULL
	)`)

	_, _ = s.db.Exec(`CREATE TABLE IF NOT EXISTS notifications (
		id              INTEGER PRIMARY KEY AUTOINCREMENT,
		category        TEXT NOT NULL,
		severity        TEXT NOT NULL DEFAULT 'warning',
		event_key       TEXT NOT NULL DEFAULT '',
		node_id         TEXT NOT NULL DEFAULT 'local',
		title           TEXT NOT NULL,
		body            TEXT NOT NULL,
		is_read         INTEGER NOT NULL DEFAULT 0,
		deliveries_json TEXT NOT NULL DEFAULT '[]',
		created_at      TEXT NOT NULL
	)`)
	_, _ = s.db.Exec(`CREATE INDEX IF NOT EXISTS idx_notifications_created ON notifications(created_at DESC)`)
	_, _ = s.db.Exec(`CREATE INDEX IF NOT EXISTS idx_notifications_unread ON notifications(is_read, id DESC)`)
	_, _ = s.db.Exec(`CREATE INDEX IF NOT EXISTS idx_notifications_event_key ON notifications(event_key, created_at DESC)`)

	_, _ = s.db.Exec(`CREATE TABLE IF NOT EXISTS ftp_users (
		id           INTEGER PRIMARY KEY AUTOINCREMENT,
		username     TEXT NOT NULL UNIQUE,
		password_enc TEXT NOT NULL DEFAULT '',
		root_dir     TEXT NOT NULL,
		writable     INTEGER NOT NULL DEFAULT 1,
		enabled      INTEGER NOT NULL DEFAULT 1,
		remark       TEXT NOT NULL DEFAULT '',
		created_at   TEXT NOT NULL,
		updated_at   TEXT NOT NULL
	)`)

	_, _ = s.db.Exec(`CREATE TABLE IF NOT EXISTS ecs_reports (
		id            INTEGER PRIMARY KEY AUTOINCREMENT,
		preset        TEXT NOT NULL DEFAULT 'quick',
		options_json  TEXT NOT NULL DEFAULT '{}',
		duration_sec  INTEGER NOT NULL DEFAULT 0,
		overall_score INTEGER NOT NULL DEFAULT 0,
		grade         TEXT NOT NULL DEFAULT 'B',
		headline      TEXT NOT NULL DEFAULT '',
		analysis_json TEXT NOT NULL DEFAULT '{}',
		raw_output    TEXT NOT NULL DEFAULT '',
		share_url     TEXT NOT NULL DEFAULT '',
		created_at    TEXT NOT NULL
	)`)
	_, _ = s.db.Exec(`CREATE INDEX IF NOT EXISTS idx_ecs_reports_created ON ecs_reports(created_at DESC)`)

	rows, err := s.db.Query("PRAGMA table_info(sites)")
	if err != nil {
		return nil
	}
	cols := make(map[string]bool)
	for rows.Next() {
		var cid, notnull, pk int
		var name, ctype string
		var dflt sql.NullString
		if rows.Scan(&cid, &name, &ctype, &notnull, &dflt, &pk) == nil {
			cols[name] = true
		}
	}
	_ = rows.Close()

	if len(cols) > 0 {
		if !cols["raw_web_config"] {
			_, _ = s.db.Exec("ALTER TABLE sites ADD COLUMN raw_web_config TEXT NOT NULL DEFAULT ''")
		}
		if !cols["raw_service_unit"] {
			_, _ = s.db.Exec("ALTER TABLE sites ADD COLUMN raw_service_unit TEXT NOT NULL DEFAULT ''")
		}
	}

	if cRows, cErr := s.db.Query("PRAGMA table_info(compose_projects)"); cErr == nil {
		cCols := make(map[string]bool)
		for cRows.Next() {
			var cid, notnull, pk int
			var name, ctype string
			var dflt sql.NullString
			if cRows.Scan(&cid, &name, &ctype, &notnull, &dflt, &pk) == nil {
				cCols[name] = true
			}
		}
		_ = cRows.Close()
		if len(cCols) > 0 && !cCols["compose_file"] {
			_, _ = s.db.Exec("ALTER TABLE compose_projects ADD COLUMN compose_file TEXT NOT NULL DEFAULT ''")
		}
	}
	return nil
}

// --- Users ---

func (s *Store) CountUsers(ctx context.Context) (int, error) {
	var n int
	err := s.db.QueryRowContext(ctx, "SELECT COUNT(*) FROM users").Scan(&n)
	return n, err
}

func (s *Store) CreateUser(ctx context.Context, username, passwordHash string) (*User, error) {
	now := time.Now().UTC()
	nowStr := now.Format(time.RFC3339)
	res, err := s.db.ExecContext(ctx,
		`INSERT INTO users (username, password_hash, created_at, updated_at) VALUES (?, ?, ?, ?)`,
		username, passwordHash, nowStr, nowStr,
	)
	if err != nil {
		return nil, err
	}
	id, err := res.LastInsertId()
	if err != nil {
		return nil, err
	}
	return &User{
		ID:           id,
		Username:     username,
		PasswordHash: passwordHash,
		CreatedAt:    now,
		UpdatedAt:    now,
	}, nil
}

func (s *Store) GetPrimaryAdmin(ctx context.Context) (*User, error) {
	return s.scanUser(s.db.QueryRowContext(ctx,
		`SELECT id, username, password_hash, totp_secret, totp_enabled, recovery_codes, created_at, updated_at
		 FROM users ORDER BY id ASC LIMIT 1`))
}

func (s *Store) GetUserByUsername(ctx context.Context, username string) (*User, error) {
	return s.scanUser(s.db.QueryRowContext(ctx,
		`SELECT id, username, password_hash, totp_secret, totp_enabled, recovery_codes, created_at, updated_at
		 FROM users WHERE username = ?`, username))
}

func (s *Store) GetUserByID(ctx context.Context, id int64) (*User, error) {
	return s.scanUser(s.db.QueryRowContext(ctx,
		`SELECT id, username, password_hash, totp_secret, totp_enabled, recovery_codes, created_at, updated_at
		 FROM users WHERE id = ?`, id))
}

func (s *Store) scanUser(row *sql.Row) (*User, error) {
	var u User
	var totpEnabled int
	var createdStr, updatedStr string
	err := row.Scan(&u.ID, &u.Username, &u.PasswordHash, &u.TOTPSecret, &totpEnabled, &u.RecoveryCodes, &createdStr, &updatedStr)
	if errors.Is(err, sql.ErrNoRows) {
		return nil, ErrNotFound
	}
	if err != nil {
		return nil, err
	}
	u.TOTPEnabled = totpEnabled != 0
	u.CreatedAt, _ = time.Parse(time.RFC3339, createdStr)
	u.UpdatedAt, _ = time.Parse(time.RFC3339, updatedStr)
	return &u, nil
}

func (s *Store) UpdateUserPassword(ctx context.Context, userID int64, passwordHash string) error {
	now := time.Now().UTC().Format(time.RFC3339)
	res, err := s.db.ExecContext(ctx,
		`UPDATE users SET password_hash = ?, updated_at = ? WHERE id = ?`,
		passwordHash, now, userID)
	if err != nil {
		return err
	}
	n, _ := res.RowsAffected()
	if n == 0 {
		return ErrNotFound
	}
	// Invalidate existing sessions on password reset.
	_, _ = s.db.ExecContext(ctx, `DELETE FROM sessions WHERE user_id = ?`, userID)
	return nil
}

func (s *Store) UpdateUsername(ctx context.Context, userID int64, newUsername string) error {
	now := time.Now().UTC().Format(time.RFC3339)
	res, err := s.db.ExecContext(ctx,
		`UPDATE users SET username = ?, updated_at = ? WHERE id = ?`,
		newUsername, now, userID)
	if err != nil {
		return err
	}
	n, _ := res.RowsAffected()
	if n == 0 {
		return ErrNotFound
	}
	return nil
}

func (s *Store) EnableUser2FA(ctx context.Context, userID int64, encryptedSecret, recoveryCodesJSON string) error {
	now := time.Now().UTC().Format(time.RFC3339)
	res, err := s.db.ExecContext(ctx,
		`UPDATE users SET totp_enabled = 1, totp_secret = ?, recovery_codes = ?, updated_at = ? WHERE id = ?`,
		encryptedSecret, recoveryCodesJSON, now, userID)
	if err != nil {
		return err
	}
	if n, _ := res.RowsAffected(); n == 0 {
		return ErrNotFound
	}
	return nil
}

func (s *Store) UpdateUserRecoveryCodes(ctx context.Context, userID int64, recoveryCodesJSON string) error {
	now := time.Now().UTC().Format(time.RFC3339)
	_, err := s.db.ExecContext(ctx,
		`UPDATE users SET recovery_codes = ?, updated_at = ? WHERE id = ?`,
		recoveryCodesJSON, now, userID)
	return err
}

func (s *Store) DisableUser2FA(ctx context.Context, userID int64) error {
	now := time.Now().UTC().Format(time.RFC3339)
	_, err := s.db.ExecContext(ctx,
		`UPDATE users SET totp_enabled = 0, totp_secret = '', recovery_codes = '', updated_at = ? WHERE id = ?`,
		now, userID)
	return err
}

// --- Sessions ---

func (s *Store) CreateSession(ctx context.Context, sess *Session) error {
	reverified := ""
	if sess.ReverifiedAt != nil {
		reverified = sess.ReverifiedAt.UTC().Format(time.RFC3339)
	}
	_, err := s.db.ExecContext(ctx,
		`INSERT INTO sessions (id, token_hash, csrf_token, user_id, ip, user_agent, created_at, last_seen_at, expires_at, reverified_at)
		 VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?)`,
		sess.ID,
		sess.TokenHash,
		sess.CSRFToken,
		sess.UserID,
		sess.IP,
		sess.UserAgent,
		sess.CreatedAt.UTC().Format(time.RFC3339),
		sess.LastSeenAt.UTC().Format(time.RFC3339),
		sess.ExpiresAt.UTC().Format(time.RFC3339),
		reverified,
	)
	return err
}

func (s *Store) GetSessionByTokenHash(ctx context.Context, tokenHash string) (*Session, error) {
	var sess Session
	var createdStr, lastSeenStr, expiresStr, reverifiedStr string
	err := s.db.QueryRowContext(ctx,
		`SELECT s.id, s.token_hash, s.csrf_token, s.user_id, u.username, s.ip, s.user_agent,
		        s.created_at, s.last_seen_at, s.expires_at, s.reverified_at
		 FROM sessions s
		 JOIN users u ON u.id = s.user_id
		 WHERE s.token_hash = ?`, tokenHash,
	).Scan(
		&sess.ID, &sess.TokenHash, &sess.CSRFToken, &sess.UserID, &sess.Username,
		&sess.IP, &sess.UserAgent, &createdStr, &lastSeenStr, &expiresStr, &reverifiedStr,
	)
	if errors.Is(err, sql.ErrNoRows) {
		return nil, ErrNotFound
	}
	if err != nil {
		return nil, err
	}
	sess.CreatedAt, _ = time.Parse(time.RFC3339, createdStr)
	sess.LastSeenAt, _ = time.Parse(time.RFC3339, lastSeenStr)
	sess.ExpiresAt, _ = time.Parse(time.RFC3339, expiresStr)
	if reverifiedStr != "" {
		if t, err := time.Parse(time.RFC3339, reverifiedStr); err == nil {
			sess.ReverifiedAt = &t
		}
	}
	return &sess, nil
}

func (s *Store) TouchSession(ctx context.Context, sessionID string, now time.Time) error {
	_, err := s.db.ExecContext(ctx,
		`UPDATE sessions SET last_seen_at = ? WHERE id = ?`,
		now.UTC().Format(time.RFC3339), sessionID)
	return err
}

func (s *Store) UpdateSessionReverified(ctx context.Context, sessionID string, at time.Time) error {
	_, err := s.db.ExecContext(ctx,
		`UPDATE sessions SET reverified_at = ?, last_seen_at = ? WHERE id = ?`,
		at.UTC().Format(time.RFC3339), at.UTC().Format(time.RFC3339), sessionID)
	return err
}

func (s *Store) GetSessionByID(ctx context.Context, sessionID string) (*Session, error) {
	var sess Session
	var createdStr, lastSeenStr, expiresStr, reverifiedStr string
	err := s.db.QueryRowContext(ctx,
		`SELECT s.id, s.token_hash, s.csrf_token, s.user_id, u.username, s.ip, s.user_agent,
		        s.created_at, s.last_seen_at, s.expires_at, s.reverified_at
		 FROM sessions s
		 JOIN users u ON u.id = s.user_id
		 WHERE s.id = ?`, sessionID,
	).Scan(
		&sess.ID, &sess.TokenHash, &sess.CSRFToken, &sess.UserID, &sess.Username,
		&sess.IP, &sess.UserAgent, &createdStr, &lastSeenStr, &expiresStr, &reverifiedStr,
	)
	if errors.Is(err, sql.ErrNoRows) {
		return nil, ErrNotFound
	}
	if err != nil {
		return nil, err
	}
	sess.CreatedAt, _ = time.Parse(time.RFC3339, createdStr)
	sess.LastSeenAt, _ = time.Parse(time.RFC3339, lastSeenStr)
	sess.ExpiresAt, _ = time.Parse(time.RFC3339, expiresStr)
	if reverifiedStr != "" {
		if t, err := time.Parse(time.RFC3339, reverifiedStr); err == nil {
			sess.ReverifiedAt = &t
		}
	}
	return &sess, nil
}

func (s *Store) ListSessionsByUser(ctx context.Context, userID int64) ([]Session, error) {
	rows, err := s.db.QueryContext(ctx,
		`SELECT s.id, s.token_hash, s.csrf_token, s.user_id, u.username, s.ip, s.user_agent,
		        s.created_at, s.last_seen_at, s.expires_at, s.reverified_at
		 FROM sessions s
		 JOIN users u ON u.id = s.user_id
		 WHERE s.user_id = ?
		 ORDER BY s.last_seen_at DESC`, userID)
	if err != nil {
		return nil, err
	}
	defer rows.Close()

	var list []Session
	for rows.Next() {
		var sess Session
		var createdStr, lastSeenStr, expiresStr, reverifiedStr string
		if err := rows.Scan(
			&sess.ID, &sess.TokenHash, &sess.CSRFToken, &sess.UserID, &sess.Username,
			&sess.IP, &sess.UserAgent, &createdStr, &lastSeenStr, &expiresStr, &reverifiedStr,
		); err != nil {
			return nil, err
		}
		sess.CreatedAt, _ = time.Parse(time.RFC3339, createdStr)
		sess.LastSeenAt, _ = time.Parse(time.RFC3339, lastSeenStr)
		sess.ExpiresAt, _ = time.Parse(time.RFC3339, expiresStr)
		if reverifiedStr != "" {
			if t, err := time.Parse(time.RFC3339, reverifiedStr); err == nil {
				sess.ReverifiedAt = &t
			}
		}
		list = append(list, sess)
	}
	return list, rows.Err()
}

func (s *Store) DeleteSessionByID(ctx context.Context, userID int64, sessionID string) error {
	res, err := s.db.ExecContext(ctx, `DELETE FROM sessions WHERE id = ? AND user_id = ?`, sessionID, userID)
	if err != nil {
		return err
	}
	if n, _ := res.RowsAffected(); n == 0 {
		return ErrNotFound
	}
	return nil
}

func (s *Store) DeleteOtherSessions(ctx context.Context, userID int64, keepSessionID string) (int64, error) {
	res, err := s.db.ExecContext(ctx, `DELETE FROM sessions WHERE user_id = ? AND id != ?`, userID, keepSessionID)
	if err != nil {
		return 0, err
	}
	n, _ := res.RowsAffected()
	return n, nil
}

func (s *Store) DeleteSessionByTokenHash(ctx context.Context, tokenHash string) error {
	_, err := s.db.ExecContext(ctx, `DELETE FROM sessions WHERE token_hash = ?`, tokenHash)
	return err
}

func (s *Store) DeleteExpiredSessions(ctx context.Context, now time.Time) error {
	_, err := s.db.ExecContext(ctx, `DELETE FROM sessions WHERE expires_at <= ?`, now.UTC().Format(time.RFC3339))
	return err
}

// --- Settings ---

func (s *Store) GetSetting(ctx context.Context, key string) (string, error) {
	var val string
	err := s.db.QueryRowContext(ctx, `SELECT value FROM settings WHERE key = ?`, key).Scan(&val)
	if errors.Is(err, sql.ErrNoRows) {
		return "", ErrNotFound
	}
	return val, err
}

func (s *Store) SetSetting(ctx context.Context, key, value string) error {
	now := time.Now().UTC().Format(time.RFC3339)
	_, err := s.db.ExecContext(ctx,
		`INSERT INTO settings (key, value, updated_at) VALUES (?, ?, ?)
		 ON CONFLICT(key) DO UPDATE SET value = excluded.value, updated_at = excluded.updated_at`,
		key, value, now)
	return err
}

func (s *Store) DeleteSetting(ctx context.Context, key string) error {
	_, err := s.db.ExecContext(ctx, `DELETE FROM settings WHERE key = ?`, key)
	return err
}

// --- API Keys ---

func (s *Store) CreateAPIKey(ctx context.Context, name, keyHash, scopesJSON string, userID int64, expiresAt *time.Time) (*APIKey, error) {
	now := time.Now().UTC()
	nowStr := now.Format(time.RFC3339)
	expStr := ""
	if expiresAt != nil {
		expStr = expiresAt.UTC().Format(time.RFC3339)
	}
	res, err := s.db.ExecContext(ctx,
		`INSERT INTO api_keys (name, key_hash, scopes, user_id, expires_at, created_at, last_used_at)
		 VALUES (?, ?, ?, ?, ?, ?, '')`,
		name, keyHash, scopesJSON, userID, expStr, nowStr)
	if err != nil {
		return nil, err
	}
	id, err := res.LastInsertId()
	if err != nil {
		return nil, err
	}
	return &APIKey{
		ID:        id,
		Name:      name,
		KeyHash:   keyHash,
		Scopes:    scopesJSON,
		UserID:    userID,
		ExpiresAt: expiresAt,
		CreatedAt: now,
	}, nil
}

func (s *Store) ListAPIKeys(ctx context.Context, userID int64) ([]APIKey, error) {
	rows, err := s.db.QueryContext(ctx,
		`SELECT id, name, key_hash, scopes, user_id, expires_at, created_at, last_used_at
		 FROM api_keys WHERE user_id = ? ORDER BY id DESC`, userID)
	if err != nil {
		return nil, err
	}
	defer rows.Close()

	var list []APIKey
	for rows.Next() {
		var k APIKey
		var expStr, createdStr, lastUsedStr string
		if err := rows.Scan(&k.ID, &k.Name, &k.KeyHash, &k.Scopes, &k.UserID, &expStr, &createdStr, &lastUsedStr); err != nil {
			return nil, err
		}
		k.CreatedAt, _ = time.Parse(time.RFC3339, createdStr)
		if expStr != "" {
			if t, err := time.Parse(time.RFC3339, expStr); err == nil {
				k.ExpiresAt = &t
			}
		}
		if lastUsedStr != "" {
			if t, err := time.Parse(time.RFC3339, lastUsedStr); err == nil {
				k.LastUsedAt = &t
			}
		}
		list = append(list, k)
	}
	return list, rows.Err()
}

func (s *Store) DeleteAPIKey(ctx context.Context, userID, keyID int64) error {
	res, err := s.db.ExecContext(ctx, `DELETE FROM api_keys WHERE id = ? AND user_id = ?`, keyID, userID)
	if err != nil {
		return err
	}
	if n, _ := res.RowsAffected(); n == 0 {
		return ErrNotFound
	}
	return nil
}

func (s *Store) LookupAPIKeyByHash(ctx context.Context, keyHash string) (*APIKey, string, error) {
	var k APIKey
	var username, expStr, createdStr, lastUsedStr string
	err := s.db.QueryRowContext(ctx,
		`SELECT k.id, k.name, k.key_hash, k.scopes, k.user_id, u.username, k.expires_at, k.created_at, k.last_used_at
		 FROM api_keys k
		 JOIN users u ON u.id = k.user_id
		 WHERE k.key_hash = ?`, keyHash,
	).Scan(&k.ID, &k.Name, &k.KeyHash, &k.Scopes, &k.UserID, &username, &expStr, &createdStr, &lastUsedStr)
	if errors.Is(err, sql.ErrNoRows) {
		return nil, "", ErrNotFound
	}
	if err != nil {
		return nil, "", err
	}
	k.CreatedAt, _ = time.Parse(time.RFC3339, createdStr)
	if expStr != "" {
		if t, err := time.Parse(time.RFC3339, expStr); err == nil {
			k.ExpiresAt = &t
		}
	}
	if lastUsedStr != "" {
		if t, err := time.Parse(time.RFC3339, lastUsedStr); err == nil {
			k.LastUsedAt = &t
		}
	}
	return &k, username, nil
}

func (s *Store) GetAPIKeyByID(ctx context.Context, keyID int64) (*APIKey, error) {
	var k APIKey
	var expStr, createdStr, lastUsedStr string
	err := s.db.QueryRowContext(ctx,
		`SELECT id, name, key_hash, scopes, user_id, expires_at, created_at, last_used_at
		 FROM api_keys WHERE id = ?`, keyID,
	).Scan(&k.ID, &k.Name, &k.KeyHash, &k.Scopes, &k.UserID, &expStr, &createdStr, &lastUsedStr)
	if errors.Is(err, sql.ErrNoRows) {
		return nil, ErrNotFound
	}
	if err != nil {
		return nil, err
	}
	k.CreatedAt, _ = time.Parse(time.RFC3339, createdStr)
	if expStr != "" {
		if t, err := time.Parse(time.RFC3339, expStr); err == nil {
			k.ExpiresAt = &t
		}
	}
	if lastUsedStr != "" {
		if t, err := time.Parse(time.RFC3339, lastUsedStr); err == nil {
			k.LastUsedAt = &t
		}
	}
	return &k, nil
}

func (s *Store) TouchAPIKey(ctx context.Context, keyID int64, now time.Time) error {
	_, err := s.db.ExecContext(ctx,
		`UPDATE api_keys SET last_used_at = ? WHERE id = ?`,
		now.UTC().Format(time.RFC3339), keyID)
	return err
}

// --- Audit Logs ---

func (s *Store) WriteAudit(ctx context.Context, actor, ip, action, target, result, detail string) error {
	_, err := s.db.ExecContext(ctx,
		`INSERT INTO audit_logs (actor, ip, action, target, result, detail, created_at)
		 VALUES (?, ?, ?, ?, ?, ?, ?)`,
		actor, ip, action, target, result, detail, time.Now().UTC().Format(time.RFC3339),
	)
	return err
}

func (s *Store) QueryAuditLogs(ctx context.Context, page, size int, actionFilter, resultFilter string) ([]AuditEntry, int, error) {
	if page < 1 {
		page = 1
	}
	if size < 1 || size > 100 {
		size = 20
	}
	var clauses []string
	var args []any
	if actionFilter = strings.TrimSpace(actionFilter); actionFilter != "" {
		clauses = append(clauses, "action LIKE ?")
		args = append(args, "%"+actionFilter+"%")
	}
	if resultFilter = strings.TrimSpace(resultFilter); resultFilter != "" {
		clauses = append(clauses, "result = ?")
		args = append(args, resultFilter)
	}
	whereSQL := ""
	if len(clauses) > 0 {
		whereSQL = " WHERE " + strings.Join(clauses, " AND ")
	}

	var total int
	if err := s.db.QueryRowContext(ctx, "SELECT COUNT(*) FROM audit_logs"+whereSQL, args...).Scan(&total); err != nil {
		return nil, 0, err
	}

	offset := (page - 1) * size
	queryArgs := append(append([]any{}, args...), size, offset)
	rows, err := s.db.QueryContext(ctx,
		`SELECT id, actor, ip, action, target, result, detail, created_at
		 FROM audit_logs`+whereSQL+` ORDER BY id DESC LIMIT ? OFFSET ?`, queryArgs...)
	if err != nil {
		return nil, 0, err
	}
	defer rows.Close()

	var list []AuditEntry
	for rows.Next() {
		var e AuditEntry
		var createdStr string
		if err := rows.Scan(&e.ID, &e.Actor, &e.IP, &e.Action, &e.Target, &e.Result, &e.Detail, &createdStr); err != nil {
			return nil, 0, err
		}
		e.CreatedAt, _ = time.Parse(time.RFC3339, createdStr)
		list = append(list, e)
	}
	return list, total, rows.Err()
}

// --- Metrics (1-minute aggregation, 30-day retention, §9 & §13) ---

func (s *Store) InsertMetricAndPrune(ctx context.Context, pt MetricPoint, retention time.Duration) error {
	_, err := s.db.ExecContext(ctx,
		`INSERT INTO metrics (ts, cpu_percent, load1, mem_used, mem_total, mem_percent, disk_used, disk_total, disk_percent, net_rx_bps, net_tx_bps)
		 VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
		 ON CONFLICT(ts) DO UPDATE SET
		   cpu_percent = excluded.cpu_percent,
		   load1 = excluded.load1,
		   mem_used = excluded.mem_used,
		   mem_total = excluded.mem_total,
		   mem_percent = excluded.mem_percent,
		   disk_used = excluded.disk_used,
		   disk_total = excluded.disk_total,
		   disk_percent = excluded.disk_percent,
		   net_rx_bps = excluded.net_rx_bps,
		   net_tx_bps = excluded.net_tx_bps`,
		pt.TS, pt.CPUPercent, pt.Load1, pt.MemUsed, pt.MemTotal, pt.MemPercent,
		pt.DiskUsed, pt.DiskTotal, pt.DiskPercent, pt.NetRxBps, pt.NetTxBps,
	)
	if err != nil {
		return err
	}
	if retention > 0 {
		cutoff := time.Now().Add(-retention).Unix()
		_, _ = s.db.ExecContext(ctx, `DELETE FROM metrics WHERE ts < ?`, cutoff)
	}
	return nil
}

func (s *Store) QueryMetrics(ctx context.Context, sinceUnix int64, maxPoints int) ([]MetricPoint, error) {
	if maxPoints <= 0 {
		maxPoints = 180
	}
	rows, err := s.db.QueryContext(ctx,
		`SELECT ts, cpu_percent, load1, mem_used, mem_total, mem_percent, disk_used, disk_total, disk_percent, net_rx_bps, net_tx_bps
		 FROM metrics WHERE ts >= ? ORDER BY ts ASC`, sinceUnix)
	if err != nil {
		return nil, err
	}
	defer rows.Close()

	var all []MetricPoint
	for rows.Next() {
		var p MetricPoint
		if err := rows.Scan(&p.TS, &p.CPUPercent, &p.Load1, &p.MemUsed, &p.MemTotal, &p.MemPercent,
			&p.DiskUsed, &p.DiskTotal, &p.DiskPercent, &p.NetRxBps, &p.NetTxBps); err != nil {
			return nil, err
		}
		all = append(all, p)
	}
	if err := rows.Err(); err != nil {
		return nil, err
	}
	if len(all) <= maxPoints {
		return all, nil
	}

	// Uniform stride downsampling preserving the latest point
	out := make([]MetricPoint, 0, maxPoints)
	step := float64(len(all)-1) / float64(maxPoints-1)
	for i := 0; i < maxPoints-1; i++ {
		idx := int(float64(i) * step)
		out = append(out, all[idx])
	}
	out = append(out, all[len(all)-1])
	return out, nil
}

func (s *Store) ListRecentAudit(ctx context.Context, limit int) ([]AuditEntry, error) {
	if limit <= 0 || limit > 200 {
		limit = 20
	}
	rows, err := s.db.QueryContext(ctx,
		`SELECT id, actor, ip, action, target, result, detail, created_at
		 FROM audit_logs ORDER BY id DESC LIMIT ?`, limit)
	if err != nil {
		return nil, err
	}
	defer rows.Close()

	var list []AuditEntry
	for rows.Next() {
		var e AuditEntry
		var createdStr string
		if err := rows.Scan(&e.ID, &e.Actor, &e.IP, &e.Action, &e.Target, &e.Result, &e.Detail, &createdStr); err != nil {
			return nil, err
		}
		e.CreatedAt, _ = time.Parse(time.RFC3339, createdStr)
		list = append(list, e)
	}
	return list, rows.Err()
}
