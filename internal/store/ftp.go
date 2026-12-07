package store

import (
	"context"
	"database/sql"
	"errors"
	"time"
)

type FTPUser struct {
	ID          int64     `json:"id"`
	Username    string    `json:"username"`
	PasswordEnc string    `json:"-"`
	RootDir     string    `json:"root_dir"`
	Writable    bool      `json:"writable"`
	Enabled     bool      `json:"enabled"`
	Remark      string    `json:"remark"`
	CreatedAt   time.Time `json:"created_at"`
	UpdatedAt   time.Time `json:"updated_at"`
}

func (s *Store) ListFTPUsers(ctx context.Context) ([]FTPUser, error) {
	rows, err := s.db.QueryContext(ctx, `
		SELECT id, username, password_enc, root_dir, writable, enabled, remark, created_at, updated_at
		FROM ftp_users
		ORDER BY id DESC`)
	if err != nil {
		return nil, err
	}
	defer rows.Close()

	var out []FTPUser
	for rows.Next() {
		var u FTPUser
		var wInt, eInt int
		var cStr, uStr string
		if err := rows.Scan(&u.ID, &u.Username, &u.PasswordEnc, &u.RootDir, &wInt, &eInt, &u.Remark, &cStr, &uStr); err != nil {
			return nil, err
		}
		u.Writable = wInt != 0
		u.Enabled = eInt != 0
		u.CreatedAt, _ = time.Parse(time.RFC3339, cStr)
		u.UpdatedAt, _ = time.Parse(time.RFC3339, uStr)
		out = append(out, u)
	}
	return out, rows.Err()
}

func (s *Store) GetFTPUser(ctx context.Context, id int64) (*FTPUser, error) {
	var u FTPUser
	var wInt, eInt int
	var cStr, uStr string
	err := s.db.QueryRowContext(ctx, `
		SELECT id, username, password_enc, root_dir, writable, enabled, remark, created_at, updated_at
		FROM ftp_users
		WHERE id = ?`, id).
		Scan(&u.ID, &u.Username, &u.PasswordEnc, &u.RootDir, &wInt, &eInt, &u.Remark, &cStr, &uStr)
	if errors.Is(err, sql.ErrNoRows) {
		return nil, ErrNotFound
	}
	if err != nil {
		return nil, err
	}
	u.Writable = wInt != 0
	u.Enabled = eInt != 0
	u.CreatedAt, _ = time.Parse(time.RFC3339, cStr)
	u.UpdatedAt, _ = time.Parse(time.RFC3339, uStr)
	return &u, nil
}

func (s *Store) CreateFTPUser(ctx context.Context, u *FTPUser) (*FTPUser, error) {
	now := time.Now().UTC()
	nowStr := now.Format(time.RFC3339)
	res, err := s.db.ExecContext(ctx, `
		INSERT INTO ftp_users (username, password_enc, root_dir, writable, enabled, remark, created_at, updated_at)
		VALUES (?, ?, ?, ?, ?, ?, ?, ?)`,
		u.Username, u.PasswordEnc, u.RootDir, ftpBoolToInt(u.Writable), ftpBoolToInt(u.Enabled), u.Remark, nowStr, nowStr)
	if err != nil {
		return nil, err
	}
	id, err := res.LastInsertId()
	if err != nil {
		return nil, err
	}
	cp := *u
	cp.ID = id
	cp.CreatedAt = now
	cp.UpdatedAt = now
	return &cp, nil
}

func (s *Store) UpdateFTPUser(ctx context.Context, u *FTPUser) error {
	nowStr := time.Now().UTC().Format(time.RFC3339)
	res, err := s.db.ExecContext(ctx, `
		UPDATE ftp_users
		SET root_dir = ?, writable = ?, enabled = ?, remark = ?, password_enc = ?, updated_at = ?
		WHERE id = ?`,
		u.RootDir, ftpBoolToInt(u.Writable), ftpBoolToInt(u.Enabled), u.Remark, u.PasswordEnc, nowStr, u.ID)
	if err != nil {
		return err
	}
	n, _ := res.RowsAffected()
	if n == 0 {
		return ErrNotFound
	}
	return nil
}

func (s *Store) DeleteFTPUser(ctx context.Context, id int64) error {
	res, err := s.db.ExecContext(ctx, `DELETE FROM ftp_users WHERE id = ?`, id)
	if err != nil {
		return err
	}
	n, _ := res.RowsAffected()
	if n == 0 {
		return ErrNotFound
	}
	return nil
}

func ftpBoolToInt(b bool) int {
	if b {
		return 1
	}
	return 0
}
