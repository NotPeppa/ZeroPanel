package store

import (
	"context"
	"database/sql"
	"errors"
	"time"
)

type ComposeProject struct {
	ID          int64     `json:"id"`
	Name        string    `json:"name"`
	DirPath     string    `json:"dir_path"`
	ComposeFile string    `json:"compose_file"`
	ComposeYML  string    `json:"compose_yml"`
	EnvContent  string    `json:"env_content"`
	Remark      string    `json:"remark"`
	AutoStart   bool      `json:"auto_start"`
	CreatedAt   time.Time `json:"created_at"`
	UpdatedAt   time.Time `json:"updated_at"`
}

func (s *Store) ListComposeProjects(ctx context.Context) ([]ComposeProject, error) {
	rows, err := s.db.QueryContext(ctx, `
		SELECT id, name, dir_path, compose_file, compose_yml, env_content, remark, auto_start, created_at, updated_at
		FROM compose_projects
		ORDER BY id DESC
	`)
	if err != nil {
		return nil, err
	}
	defer rows.Close()

	var out []ComposeProject
	for rows.Next() {
		var item ComposeProject
		var autoInt int
		var cStr, uStr string
		if err := rows.Scan(
			&item.ID, &item.Name, &item.DirPath, &item.ComposeFile, &item.ComposeYML, &item.EnvContent,
			&item.Remark, &autoInt, &cStr, &uStr,
		); err != nil {
			return nil, err
		}
		item.AutoStart = autoInt != 0
		item.CreatedAt, _ = time.Parse(time.RFC3339Nano, cStr)
		item.UpdatedAt, _ = time.Parse(time.RFC3339Nano, uStr)
		out = append(out, item)
	}
	return out, rows.Err()
}

func (s *Store) GetComposeProject(ctx context.Context, id int64) (*ComposeProject, error) {
	row := s.db.QueryRowContext(ctx, `
		SELECT id, name, dir_path, compose_file, compose_yml, env_content, remark, auto_start, created_at, updated_at
		FROM compose_projects WHERE id = ?
	`, id)
	var item ComposeProject
	var autoInt int
	var cStr, uStr string
	if err := row.Scan(
		&item.ID, &item.Name, &item.DirPath, &item.ComposeFile, &item.ComposeYML, &item.EnvContent,
		&item.Remark, &autoInt, &cStr, &uStr,
	); err != nil {
		if errors.Is(err, sql.ErrNoRows) {
			return nil, ErrNotFound
		}
		return nil, err
	}
	item.AutoStart = autoInt != 0
	item.CreatedAt, _ = time.Parse(time.RFC3339Nano, cStr)
	item.UpdatedAt, _ = time.Parse(time.RFC3339Nano, uStr)
	return &item, nil
}

func (s *Store) CreateComposeProject(ctx context.Context, p *ComposeProject) (*ComposeProject, error) {
	now := time.Now().UTC().Format(time.RFC3339Nano)
	autoInt := 0
	if p.AutoStart {
		autoInt = 1
	}
	res, err := s.db.ExecContext(ctx, `
		INSERT INTO compose_projects (name, dir_path, compose_file, compose_yml, env_content, remark, auto_start, created_at, updated_at)
		VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)
	`, p.Name, p.DirPath, p.ComposeFile, p.ComposeYML, p.EnvContent, p.Remark, autoInt, now, now)
	if err != nil {
		return nil, err
	}
	id, err := res.LastInsertId()
	if err != nil {
		return nil, err
	}
	return s.GetComposeProject(ctx, id)
}

func (s *Store) UpdateComposeProject(ctx context.Context, p *ComposeProject) (*ComposeProject, error) {
	now := time.Now().UTC().Format(time.RFC3339Nano)
	autoInt := 0
	if p.AutoStart {
		autoInt = 1
	}
	res, err := s.db.ExecContext(ctx, `
		UPDATE compose_projects
		SET compose_file = ?, compose_yml = ?, env_content = ?, remark = ?, auto_start = ?, updated_at = ?
		WHERE id = ?
	`, p.ComposeFile, p.ComposeYML, p.EnvContent, p.Remark, autoInt, now, p.ID)
	if err != nil {
		return nil, err
	}
	n, _ := res.RowsAffected()
	if n == 0 {
		return nil, ErrNotFound
	}
	return s.GetComposeProject(ctx, p.ID)
}

func (s *Store) DeleteComposeProject(ctx context.Context, id int64) error {
	res, err := s.db.ExecContext(ctx, `DELETE FROM compose_projects WHERE id = ?`, id)
	if err != nil {
		return err
	}
	n, _ := res.RowsAffected()
	if n == 0 {
		return ErrNotFound
	}
	return nil
}
