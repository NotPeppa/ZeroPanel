package store

import (
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"time"

	"modernc.org/sqlite"
	sqlite3 "modernc.org/sqlite/lib"

	"github.com/NotPeppa/ZeroPanel/internal/uptime"
)

var ErrWebsiteMonitorLimit = errors.New("website monitor limit reached")
var ErrWebsiteMonitorExists = errors.New("website monitor already exists")

const WebsiteMonitorHistorySize = 24

type WebsiteMonitorRound struct {
	CheckedAt time.Time `json:"checked_at"`
	Succeeded int       `json:"succeeded"`
	Failed    int       `json:"failed"`
	Unknown   int       `json:"unknown"`
}

type WebsiteMonitor struct {
	uptime.Target
	Name     string                `json:"name"`
	Snapshot uptime.Snapshot       `json:"snapshot"`
	Alerting bool                  `json:"alerting"`
	History  []WebsiteMonitorRound `json:"history"`
}

func (s *Store) ListWebsiteMonitors(ctx context.Context) ([]WebsiteMonitor, error) {
	rows, err := s.db.QueryContext(ctx, "SELECT id, name, url, snapshot, alerting, history FROM website_monitors ORDER BY id")
	if err != nil {
		return nil, err
	}
	defer rows.Close()

	monitors := make([]WebsiteMonitor, 0)
	for rows.Next() {
		var monitor WebsiteMonitor
		var snapshot, history string
		if err := rows.Scan(&monitor.ID, &monitor.Name, &monitor.URL, &snapshot, &monitor.Alerting, &history); err != nil {
			return nil, err
		}
		if err := json.Unmarshal([]byte(snapshot), &monitor.Snapshot); err != nil {
			return nil, err
		}
		monitor.Snapshot.Normalize()
		if err := json.Unmarshal([]byte(history), &monitor.History); err != nil {
			return nil, err
		}
		monitors = append(monitors, monitor)
	}
	return monitors, rows.Err()
}

func (s *Store) CreateWebsiteMonitor(ctx context.Context, name, url string) error {
	res, err := s.db.ExecContext(ctx, `
		INSERT INTO website_monitors (name, url) SELECT ?, ?
		WHERE (SELECT COUNT(*) FROM website_monitors) < ?
		ON CONFLICT(url) DO NOTHING`, name, url, uptime.MaxTargets)
	if err != nil {
		return err
	}
	count, err := res.RowsAffected()
	if err != nil || count != 0 {
		return err
	}
	var exists bool
	if err := s.db.QueryRowContext(ctx, "SELECT EXISTS(SELECT 1 FROM website_monitors WHERE url = ?)", url).Scan(&exists); err != nil {
		return err
	}
	if exists {
		return ErrWebsiteMonitorExists
	}
	return ErrWebsiteMonitorLimit
}

func (s *Store) UpdateWebsiteMonitor(ctx context.Context, id int64, name, targetURL string) error {
	// Changing a URL resets its state and invalidates reports from rounds already under way.
	res, err := s.db.ExecContext(ctx, `
		UPDATE website_monitors
		SET name = :name, url = :target,
		    snapshot = CASE WHEN url != :target THEN '{}' ELSE snapshot END,
		    history = CASE WHEN url != :target THEN '[]' ELSE history END,
		    alerting = CASE WHEN url != :target THEN 0 ELSE alerting END,
		    round_at = CASE WHEN url != :target
		                    THEN MAX(round_at, CAST(unixepoch('subsec') * 1000 AS INTEGER))
		                    ELSE round_at END
		WHERE id = :id`,
		sql.Named("name", name), sql.Named("target", targetURL), sql.Named("id", id))
	if err != nil {
		var sqliteErr *sqlite.Error
		if errors.As(err, &sqliteErr) && sqliteErr.Code() == sqlite3.SQLITE_CONSTRAINT_UNIQUE {
			return ErrWebsiteMonitorExists
		}
		return err
	}
	count, err := res.RowsAffected()
	if err == nil && count == 0 {
		return ErrNotFound
	}
	return err
}

func (s *Store) DeleteWebsiteMonitor(ctx context.Context, id int64) error {
	_, err := s.db.ExecContext(ctx, "DELETE FROM website_monitors WHERE id = ?", id)
	return err
}

func (s *Store) GetWebsiteMonitorRound(ctx context.Context, id int64, checkedAt time.Time) (uptime.Snapshot, error) {
	var nodes sql.NullString
	err := s.db.QueryRowContext(ctx, `
		SELECT detail.nodes
		FROM website_monitors AS monitor
		JOIN json_each(monitor.history) AS round
		LEFT JOIN website_monitor_round_nodes AS detail
		    ON detail.monitor_id = monitor.id AND detail.checked_at = :checked_at
		WHERE monitor.id = :id AND json_extract(round.value, '$.checked_at') = :checked_at`,
		sql.Named("id", id), sql.Named("checked_at", checkedAt.UTC().Format(time.RFC3339Nano))).Scan(&nodes)
	if errors.Is(err, sql.ErrNoRows) {
		return uptime.Snapshot{}, ErrNotFound
	}
	if err != nil {
		return uptime.Snapshot{}, err
	}
	snapshot := uptime.Snapshot{CheckedAt: checkedAt.UTC()}
	if nodes.Valid {
		if err := json.Unmarshal([]byte(nodes.String), &snapshot.Nodes); err != nil {
			return uptime.Snapshot{}, err
		}
		snapshot.Normalize()
	}
	return snapshot, nil
}

func (s *Store) SaveWebsiteMonitorSnapshot(ctx context.Context, id int64, round time.Time, snapshot uptime.Snapshot) error {
	snapshot.CheckedAt = snapshot.CheckedAt.UTC()
	data, err := json.Marshal(snapshot)
	if err != nil {
		return err
	}
	history, err := json.Marshal(WebsiteMonitorRound{
		CheckedAt: snapshot.CheckedAt,
		Succeeded: len(snapshot.Nodes) - snapshot.Failed - snapshot.Unknown,
		Failed:    snapshot.Failed,
		Unknown:   snapshot.Unknown,
	})
	if err != nil {
		return err
	}
	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		return err
	}
	defer tx.Rollback()
	res, err := tx.ExecContext(ctx, `
		UPDATE website_monitors
		SET snapshot = :snapshot, round_at = :round_at,
		    history = json_insert(
		        CASE WHEN json_array_length(history) >= :history_size THEN json_remove(history, '$[0]')
		             ELSE history END,
		        '$[#]', json(:sample))
		WHERE id = :id AND round_at < :round_at`,
		sql.Named("snapshot", string(data)), sql.Named("round_at", round.UnixMilli()),
		sql.Named("history_size", WebsiteMonitorHistorySize), sql.Named("sample", string(history)), sql.Named("id", id))
	if err != nil {
		return err
	}
	count, err := res.RowsAffected()
	if err != nil || count == 0 {
		return err
	}
	_, err = tx.ExecContext(ctx, `
		INSERT INTO website_monitor_round_nodes (monitor_id, checked_at, nodes)
		VALUES (?, json_extract(?, '$.checked_at'), COALESCE(json_extract(?, '$.nodes'), '[]'))`, id, string(data), string(data))
	if err != nil {
		return err
	}
	return tx.Commit()
}

func (s *Store) SetWebsiteMonitorAlerting(ctx context.Context, target uptime.Target, alerting bool) error {
	_, err := s.db.ExecContext(ctx, "UPDATE website_monitors SET alerting = ? WHERE id = ? AND url = ? AND snapshot != '{}'",
		alerting, target.ID, target.URL)
	return err
}
