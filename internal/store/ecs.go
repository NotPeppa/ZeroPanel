package store

import (
	"context"
	"database/sql"
	"errors"
	"time"
)

type ECSReportBrief struct {
	ID           int64     `json:"id"`
	Preset       string    `json:"preset"`
	OptionsJSON  string    `json:"options_json"`
	DurationSec  int       `json:"duration_sec"`
	OverallScore int       `json:"overall_score"`
	Grade        string    `json:"grade"`
	Headline     string    `json:"headline"`
	ShareURL     string    `json:"share_url"`
	CreatedAt    time.Time `json:"created_at"`
}

type ECSReportRecord struct {
	ECSReportBrief
	AnalysisJSON string `json:"analysis_json"`
	RawOutput    string `json:"raw_output"`
}

func (s *Store) CreateECSReport(ctx context.Context, rec *ECSReportRecord, maxRetain int) (*ECSReportRecord, error) {
	now := time.Now().UTC()
	nowStr := now.Format(time.RFC3339)
	res, err := s.db.ExecContext(ctx, `
		INSERT INTO ecs_reports (
			preset, options_json, duration_sec, overall_score, grade, headline,
			analysis_json, raw_output, share_url, created_at
		) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?)`,
		rec.Preset, rec.OptionsJSON, rec.DurationSec, rec.OverallScore, rec.Grade,
		rec.Headline, rec.AnalysisJSON, rec.RawOutput, rec.ShareURL, nowStr)
	if err != nil {
		return nil, err
	}
	id, err := res.LastInsertId()
	if err != nil {
		return nil, err
	}
	if maxRetain > 0 {
		_, _ = s.db.ExecContext(ctx, `
			DELETE FROM ecs_reports
			WHERE id NOT IN (
				SELECT id FROM ecs_reports ORDER BY id DESC LIMIT ?
			)`, maxRetain)
	}
	cp := *rec
	cp.ID = id
	cp.CreatedAt = now
	return &cp, nil
}

func (s *Store) ListECSReports(ctx context.Context, limit int) ([]ECSReportBrief, error) {
	if limit <= 0 || limit > 100 {
		limit = 30
	}
	rows, err := s.db.QueryContext(ctx, `
		SELECT id, preset, options_json, duration_sec, overall_score, grade, headline, share_url, created_at
		FROM ecs_reports
		ORDER BY id DESC
		LIMIT ?`, limit)
	if err != nil {
		return nil, err
	}
	defer rows.Close()

	var out []ECSReportBrief
	for rows.Next() {
		var item ECSReportBrief
		var cStr string
		if err := rows.Scan(
			&item.ID, &item.Preset, &item.OptionsJSON, &item.DurationSec,
			&item.OverallScore, &item.Grade, &item.Headline, &item.ShareURL, &cStr,
		); err != nil {
			return nil, err
		}
		item.CreatedAt, _ = time.Parse(time.RFC3339, cStr)
		out = append(out, item)
	}
	return out, rows.Err()
}

func (s *Store) GetECSReport(ctx context.Context, id int64) (*ECSReportRecord, error) {
	var rec ECSReportRecord
	var cStr string
	err := s.db.QueryRowContext(ctx, `
		SELECT id, preset, options_json, duration_sec, overall_score, grade, headline,
		       analysis_json, raw_output, share_url, created_at
		FROM ecs_reports
		WHERE id = ?`, id).Scan(
		&rec.ID, &rec.Preset, &rec.OptionsJSON, &rec.DurationSec,
		&rec.OverallScore, &rec.Grade, &rec.Headline,
		&rec.AnalysisJSON, &rec.RawOutput, &rec.ShareURL, &cStr,
	)
	if errors.Is(err, sql.ErrNoRows) {
		return nil, ErrNotFound
	}
	if err != nil {
		return nil, err
	}
	rec.CreatedAt, _ = time.Parse(time.RFC3339, cStr)
	return &rec, nil
}

func (s *Store) GetLatestECSReport(ctx context.Context) (*ECSReportRecord, error) {
	var rec ECSReportRecord
	var cStr string
	err := s.db.QueryRowContext(ctx, `
		SELECT id, preset, options_json, duration_sec, overall_score, grade, headline,
		       analysis_json, raw_output, share_url, created_at
		FROM ecs_reports
		ORDER BY id DESC
		LIMIT 1`).Scan(
		&rec.ID, &rec.Preset, &rec.OptionsJSON, &rec.DurationSec,
		&rec.OverallScore, &rec.Grade, &rec.Headline,
		&rec.AnalysisJSON, &rec.RawOutput, &rec.ShareURL, &cStr,
	)
	if errors.Is(err, sql.ErrNoRows) {
		return nil, ErrNotFound
	}
	if err != nil {
		return nil, err
	}
	rec.CreatedAt, _ = time.Parse(time.RFC3339, cStr)
	return &rec, nil
}

func (s *Store) DeleteECSReport(ctx context.Context, id int64) error {
	res, err := s.db.ExecContext(ctx, `DELETE FROM ecs_reports WHERE id = ?`, id)
	if err != nil {
		return err
	}
	n, _ := res.RowsAffected()
	if n == 0 {
		return ErrNotFound
	}
	return nil
}

func (s *Store) ClearECSReports(ctx context.Context) error {
	_, err := s.db.ExecContext(ctx, `DELETE FROM ecs_reports`)
	return err
}
