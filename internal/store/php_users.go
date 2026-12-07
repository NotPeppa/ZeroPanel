package store

import (
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"time"
)

type PHPRuntime struct {
	Version      string            `json:"version"`
	Installed    bool              `json:"installed"`
	Extensions   []string          `json:"extensions"`
	INIOverrides map[string]string `json:"ini_overrides"`
	CreatedAt    time.Time         `json:"created_at"`
	UpdatedAt    time.Time         `json:"updated_at"`
}

type SiteUserRecord struct {
	Username       string    `json:"username"`
	UID            int       `json:"uid"`
	GID            int       `json:"gid"`
	ManagedByPanel bool      `json:"managed_by_panel"`
	CreatedAt      time.Time `json:"created_at"`
}

// --- PHP Runtimes ---

func (s *Store) UpsertPHPRuntime(ctx context.Context, rt *PHPRuntime) error {
	nowStr := time.Now().UTC().Format(time.RFC3339)
	extBytes, _ := json.Marshal(rt.Extensions)
	if rt.Extensions == nil {
		extBytes = []byte("[]")
	}
	iniBytes, _ := json.Marshal(rt.INIOverrides)
	if rt.INIOverrides == nil {
		iniBytes = []byte("{}")
	}
	_, err := s.db.ExecContext(ctx,
		`INSERT INTO php_runtimes (version, installed, extensions, ini_overrides, created_at, updated_at)
		 VALUES (?, ?, ?, ?, ?, ?)
		 ON CONFLICT(version) DO UPDATE SET
		   installed = excluded.installed,
		   extensions = excluded.extensions,
		   ini_overrides = excluded.ini_overrides,
		   updated_at = excluded.updated_at`,
		rt.Version, boolInt(rt.Installed), string(extBytes), string(iniBytes), nowStr, nowStr)
	return err
}

func (s *Store) GetPHPRuntime(ctx context.Context, ver string) (*PHPRuntime, error) {
	var rt PHPRuntime
	var instInt int
	var extJSON, iniJSON, createdStr, updatedStr string
	err := s.db.QueryRowContext(ctx,
		`SELECT version, installed, extensions, ini_overrides, created_at, updated_at
		 FROM php_runtimes WHERE version = ?`, ver).Scan(
		&rt.Version, &instInt, &extJSON, &iniJSON, &createdStr, &updatedStr)
	if errors.Is(err, sql.ErrNoRows) {
		return nil, ErrNotFound
	}
	if err != nil {
		return nil, err
	}
	rt.Installed = instInt != 0
	_ = json.Unmarshal([]byte(extJSON), &rt.Extensions)
	_ = json.Unmarshal([]byte(iniJSON), &rt.INIOverrides)
	if rt.INIOverrides == nil {
		rt.INIOverrides = map[string]string{}
	}
	rt.CreatedAt, _ = time.Parse(time.RFC3339, createdStr)
	rt.UpdatedAt, _ = time.Parse(time.RFC3339, updatedStr)
	return &rt, nil
}

func (s *Store) ListPHPRuntimes(ctx context.Context) ([]PHPRuntime, error) {
	rows, err := s.db.QueryContext(ctx,
		`SELECT version, installed, extensions, ini_overrides, created_at, updated_at
		 FROM php_runtimes ORDER BY version DESC`)
	if err != nil {
		return nil, err
	}
	defer rows.Close()

	var list []PHPRuntime
	for rows.Next() {
		var rt PHPRuntime
		var instInt int
		var extJSON, iniJSON, createdStr, updatedStr string
		if err := rows.Scan(&rt.Version, &instInt, &extJSON, &iniJSON, &createdStr, &updatedStr); err != nil {
			return nil, err
		}
		rt.Installed = instInt != 0
		_ = json.Unmarshal([]byte(extJSON), &rt.Extensions)
		_ = json.Unmarshal([]byte(iniJSON), &rt.INIOverrides)
		if rt.INIOverrides == nil {
			rt.INIOverrides = map[string]string{}
		}
		rt.CreatedAt, _ = time.Parse(time.RFC3339, createdStr)
		rt.UpdatedAt, _ = time.Parse(time.RFC3339, updatedStr)
		list = append(list, rt)
	}
	return list, rows.Err()
}

// --- Site Users (§9.3.1) ---

func (s *Store) UpsertSiteUser(ctx context.Context, u *SiteUserRecord) error {
	nowStr := time.Now().UTC().Format(time.RFC3339)
	_, err := s.db.ExecContext(ctx,
		`INSERT INTO site_users (username, uid, gid, managed_by_panel, created_at)
		 VALUES (?, ?, ?, ?, ?)
		 ON CONFLICT(username) DO UPDATE SET uid = excluded.uid, gid = excluded.gid`,
		u.Username, u.UID, u.GID, boolInt(u.ManagedByPanel), nowStr)
	return err
}

func (s *Store) GetSiteUser(ctx context.Context, username string) (*SiteUserRecord, error) {
	var u SiteUserRecord
	var managedInt int
	var createdStr string
	err := s.db.QueryRowContext(ctx,
		`SELECT username, uid, gid, managed_by_panel, created_at FROM site_users WHERE username = ?`, username).Scan(
		&u.Username, &u.UID, &u.GID, &managedInt, &createdStr)
	if errors.Is(err, sql.ErrNoRows) {
		return nil, ErrNotFound
	}
	if err != nil {
		return nil, err
	}
	u.ManagedByPanel = managedInt != 0
	u.CreatedAt, _ = time.Parse(time.RFC3339, createdStr)
	return &u, nil
}

func (s *Store) ListSiteUsers(ctx context.Context) ([]SiteUserRecord, error) {
	rows, err := s.db.QueryContext(ctx,
		`SELECT username, uid, gid, managed_by_panel, created_at FROM site_users ORDER BY username ASC`)
	if err != nil {
		return nil, err
	}
	defer rows.Close()

	var list []SiteUserRecord
	for rows.Next() {
		var u SiteUserRecord
		var managedInt int
		var createdStr string
		if err := rows.Scan(&u.Username, &u.UID, &u.GID, &managedInt, &createdStr); err != nil {
			return nil, err
		}
		u.ManagedByPanel = managedInt != 0
		u.CreatedAt, _ = time.Parse(time.RFC3339, createdStr)
		list = append(list, u)
	}
	return list, rows.Err()
}

func (s *Store) DeleteSiteUser(ctx context.Context, username string) error {
	_, err := s.db.ExecContext(ctx, `DELETE FROM site_users WHERE username = ?`, username)
	return err
}

func (s *Store) CountSitesByUser(ctx context.Context, username string) (int, error) {
	var n int
	err := s.db.QueryRowContext(ctx, `SELECT COUNT(*) FROM sites WHERE site_user = ?`, username).Scan(&n)
	return n, err
}

func (s *Store) CountSitesByPHPVersion(ctx context.Context, ver string) (int, error) {
	var n int
	err := s.db.QueryRowContext(ctx, `SELECT COUNT(*) FROM sites WHERE site_type = 'php' AND php_version = ?`, ver).Scan(&n)
	return n, err
}
