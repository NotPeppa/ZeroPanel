package store

import (
	"context"
	"database/sql"
	"errors"
	"time"
)

type LanguageRuntime struct {
	ID          string    `json:"id"`
	Lang        string    `json:"lang"` // "java" | "python"
	Name        string    `json:"name"`
	Version     string    `json:"version"`
	Source      string    `json:"source"` // "adoptium" | "pkg" | "custom" | "tarball"
	HomeDir     string    `json:"home_dir"`
	BinaryPath  string    `json:"binary_path"`
	PackageName string    `json:"package_name"`
	CreatedAt   time.Time `json:"created_at"`
}

func (s *Store) UpsertLanguageRuntime(ctx context.Context, rt *LanguageRuntime) error {
	nowStr := time.Now().UTC().Format(time.RFC3339)
	_, err := s.db.ExecContext(ctx,
		`INSERT INTO language_runtimes (id, lang, name, version, source, home_dir, binary_path, package_name, created_at)
		 VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)
		 ON CONFLICT(id) DO UPDATE SET
		   name = excluded.name,
		   version = excluded.version,
		   source = excluded.source,
		   home_dir = excluded.home_dir,
		   binary_path = excluded.binary_path,
		   package_name = excluded.package_name`,
		rt.ID, rt.Lang, rt.Name, rt.Version, rt.Source, rt.HomeDir, rt.BinaryPath, rt.PackageName, nowStr)
	return err
}

func (s *Store) GetLanguageRuntime(ctx context.Context, id string) (*LanguageRuntime, error) {
	var rt LanguageRuntime
	var createdStr string
	err := s.db.QueryRowContext(ctx,
		`SELECT id, lang, name, version, source, home_dir, binary_path, package_name, created_at
		 FROM language_runtimes WHERE id = ?`, id).Scan(
		&rt.ID, &rt.Lang, &rt.Name, &rt.Version, &rt.Source, &rt.HomeDir, &rt.BinaryPath, &rt.PackageName, &createdStr)
	if errors.Is(err, sql.ErrNoRows) {
		return nil, ErrNotFound
	}
	if err != nil {
		return nil, err
	}
	rt.CreatedAt, _ = time.Parse(time.RFC3339, createdStr)
	return &rt, nil
}

func (s *Store) ListLanguageRuntimes(ctx context.Context, lang string) ([]LanguageRuntime, error) {
	var (
		rows *sql.Rows
		err  error
	)
	if lang != "" {
		rows, err = s.db.QueryContext(ctx,
			`SELECT id, lang, name, version, source, home_dir, binary_path, package_name, created_at
			 FROM language_runtimes WHERE lang = ? ORDER BY created_at DESC, id ASC`, lang)
	} else {
		rows, err = s.db.QueryContext(ctx,
			`SELECT id, lang, name, version, source, home_dir, binary_path, package_name, created_at
			 FROM language_runtimes ORDER BY created_at DESC, id ASC`)
	}
	if err != nil {
		return nil, err
	}
	defer rows.Close()

	var out []LanguageRuntime
	for rows.Next() {
		var rt LanguageRuntime
		var createdStr string
		if err := rows.Scan(
			&rt.ID, &rt.Lang, &rt.Name, &rt.Version, &rt.Source, &rt.HomeDir, &rt.BinaryPath, &rt.PackageName, &createdStr,
		); err != nil {
			return nil, err
		}
		rt.CreatedAt, _ = time.Parse(time.RFC3339, createdStr)
		out = append(out, rt)
	}
	return out, rows.Err()
}

func (s *Store) DeleteLanguageRuntime(ctx context.Context, id string) error {
	res, err := s.db.ExecContext(ctx, `DELETE FROM language_runtimes WHERE id = ?`, id)
	if err != nil {
		return err
	}
	if n, _ := res.RowsAffected(); n == 0 {
		return ErrNotFound
	}
	return nil
}

func (s *Store) CountSitesUsingLanguageRuntime(ctx context.Context, lang, id, binaryPath string) (int, error) {
	var n int
	if lang == "java" {
		err := s.db.QueryRowContext(ctx,
			`SELECT COUNT(*) FROM sites WHERE site_type = 'java' AND (app_runtime = ? OR app_runtime = ?)`,
			id, binaryPath).Scan(&n)
		return n, err
	}
	err := s.db.QueryRowContext(ctx,
		`SELECT COUNT(*) FROM sites WHERE site_type = 'python' AND (python_runtime = ? OR python_runtime = ?)`,
		id, binaryPath).Scan(&n)
	return n, err
}
