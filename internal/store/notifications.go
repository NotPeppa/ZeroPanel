package store

import (
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"strings"
	"time"
)

type NotifyChannelRecord struct {
	ID         int64             `json:"id"`
	Name       string            `json:"name"`
	Type       string            `json:"type"` // webhook | feishu | dingtalk | wecom | telegram | wxpusher | bark | serverchan | gotify | smtp
	Enabled    bool              `json:"enabled"`
	Config     map[string]string `json:"config"`
	SecretsEnc string            `json:"-"`
	HasSecrets bool              `json:"has_secrets"`
	Events     []string          `json:"events"`
	LastStatus string            `json:"last_status"`
	LastError  string            `json:"last_error"`
	LastSentAt *time.Time        `json:"last_sent_at,omitempty"`
	CreatedAt  time.Time         `json:"created_at"`
	UpdatedAt  time.Time         `json:"updated_at"`
}

type ChannelDeliveryLog struct {
	ChannelID   int64  `json:"channel_id"`
	ChannelName string `json:"channel_name"`
	ChannelType string `json:"channel_type"`
	Status      string `json:"status"` // success | failed
	Error       string `json:"error,omitempty"`
}

type NotificationRecord struct {
	ID         int64                `json:"id"`
	Category   string               `json:"category"` // resource | security | cert | cron | backup | cluster | test
	Severity   string               `json:"severity"` // info | warning | critical | recovery
	EventKey   string               `json:"event_key"`
	NodeID     string               `json:"node_id"`
	Title      string               `json:"title"`
	Body       string               `json:"body"`
	IsRead     bool                 `json:"is_read"`
	Deliveries []ChannelDeliveryLog `json:"deliveries"`
	CreatedAt  time.Time            `json:"created_at"`
}

func (s *Store) CreateNotifyChannel(ctx context.Context, ch *NotifyChannelRecord) (*NotifyChannelRecord, error) {
	nowStr := time.Now().UTC().Format(time.RFC3339)
	cfgBytes, _ := json.Marshal(ch.Config)
	if ch.Config == nil {
		cfgBytes = []byte("{}")
	}
	evBytes, _ := json.Marshal(ch.Events)
	if len(ch.Events) == 0 {
		evBytes = []byte(`["*"]`)
	}
	res, err := s.db.ExecContext(ctx,
		`INSERT INTO notify_channels (name, type, enabled, config_json, secrets_enc, events_json, last_status, last_error, last_sent_at, created_at, updated_at)
		 VALUES (?, ?, ?, ?, ?, ?, '', '', '', ?, ?)`,
		strings.TrimSpace(ch.Name), strings.ToLower(strings.TrimSpace(ch.Type)), boolInt(ch.Enabled),
		string(cfgBytes), ch.SecretsEnc, string(evBytes), nowStr, nowStr)
	if err != nil {
		return nil, err
	}
	id, err := res.LastInsertId()
	if err != nil {
		return nil, err
	}
	return s.GetNotifyChannel(ctx, id)
}

func (s *Store) UpdateNotifyChannel(ctx context.Context, ch *NotifyChannelRecord) (*NotifyChannelRecord, error) {
	nowStr := time.Now().UTC().Format(time.RFC3339)
	cfgBytes, _ := json.Marshal(ch.Config)
	if ch.Config == nil {
		cfgBytes = []byte("{}")
	}
	evBytes, _ := json.Marshal(ch.Events)
	if len(ch.Events) == 0 {
		evBytes = []byte(`["*"]`)
	}
	res, err := s.db.ExecContext(ctx,
		`UPDATE notify_channels
		 SET name = ?, type = ?, enabled = ?, config_json = ?, secrets_enc = ?, events_json = ?, updated_at = ?
		 WHERE id = ?`,
		strings.TrimSpace(ch.Name), strings.ToLower(strings.TrimSpace(ch.Type)), boolInt(ch.Enabled),
		string(cfgBytes), ch.SecretsEnc, string(evBytes), nowStr, ch.ID)
	if err != nil {
		return nil, err
	}
	if n, _ := res.RowsAffected(); n == 0 {
		return nil, ErrNotFound
	}
	return s.GetNotifyChannel(ctx, ch.ID)
}

func (s *Store) UpdateNotifyChannelStatus(ctx context.Context, id int64, status, errMsg string, sentAt time.Time) error {
	sentStr := sentAt.UTC().Format(time.RFC3339)
	_, err := s.db.ExecContext(ctx,
		`UPDATE notify_channels SET last_status = ?, last_error = ?, last_sent_at = ? WHERE id = ?`,
		status, errMsg, sentStr, id)
	return err
}

func (s *Store) GetNotifyChannel(ctx context.Context, id int64) (*NotifyChannelRecord, error) {
	row := s.db.QueryRowContext(ctx,
		`SELECT id, name, type, enabled, config_json, secrets_enc, events_json, last_status, last_error, last_sent_at, created_at, updated_at
		 FROM notify_channels WHERE id = ?`, id)
	return scanNotifyChannel(row)
}

func (s *Store) ListNotifyChannels(ctx context.Context) ([]NotifyChannelRecord, error) {
	rows, err := s.db.QueryContext(ctx,
		`SELECT id, name, type, enabled, config_json, secrets_enc, events_json, last_status, last_error, last_sent_at, created_at, updated_at
		 FROM notify_channels ORDER BY id ASC`)
	if err != nil {
		return nil, err
	}
	defer rows.Close()

	var out []NotifyChannelRecord
	for rows.Next() {
		ch, err := scanNotifyChannelRows(rows)
		if err != nil {
			return nil, err
		}
		out = append(out, *ch)
	}
	return out, rows.Err()
}

func (s *Store) DeleteNotifyChannel(ctx context.Context, id int64) error {
	res, err := s.db.ExecContext(ctx, `DELETE FROM notify_channels WHERE id = ?`, id)
	if err != nil {
		return err
	}
	if n, _ := res.RowsAffected(); n == 0 {
		return ErrNotFound
	}
	return nil
}

func scanNotifyChannel(row *sql.Row) (*NotifyChannelRecord, error) {
	var ch NotifyChannelRecord
	var enInt int
	var cfgJSON, evJSON, sentStr, createdStr, updatedStr string
	err := row.Scan(
		&ch.ID, &ch.Name, &ch.Type, &enInt, &cfgJSON, &ch.SecretsEnc, &evJSON,
		&ch.LastStatus, &ch.LastError, &sentStr, &createdStr, &updatedStr,
	)
	if errors.Is(err, sql.ErrNoRows) {
		return nil, ErrNotFound
	}
	if err != nil {
		return nil, err
	}
	populateNotifyChannel(&ch, enInt, cfgJSON, evJSON, sentStr, createdStr, updatedStr)
	return &ch, nil
}

func scanNotifyChannelRows(rows *sql.Rows) (*NotifyChannelRecord, error) {
	var ch NotifyChannelRecord
	var enInt int
	var cfgJSON, evJSON, sentStr, createdStr, updatedStr string
	if err := rows.Scan(
		&ch.ID, &ch.Name, &ch.Type, &enInt, &cfgJSON, &ch.SecretsEnc, &evJSON,
		&ch.LastStatus, &ch.LastError, &sentStr, &createdStr, &updatedStr,
	); err != nil {
		return nil, err
	}
	populateNotifyChannel(&ch, enInt, cfgJSON, evJSON, sentStr, createdStr, updatedStr)
	return &ch, nil
}

func populateNotifyChannel(ch *NotifyChannelRecord, enInt int, cfgJSON, evJSON, sentStr, createdStr, updatedStr string) {
	ch.Enabled = enInt != 0
	ch.HasSecrets = ch.SecretsEnc != ""
	_ = json.Unmarshal([]byte(cfgJSON), &ch.Config)
	if ch.Config == nil {
		ch.Config = map[string]string{}
	}
	_ = json.Unmarshal([]byte(evJSON), &ch.Events)
	if len(ch.Events) == 0 {
		ch.Events = []string{"*"}
	}
	if sentStr != "" {
		if t, err := time.Parse(time.RFC3339, sentStr); err == nil {
			ch.LastSentAt = &t
		}
	}
	ch.CreatedAt, _ = time.Parse(time.RFC3339, createdStr)
	ch.UpdatedAt, _ = time.Parse(time.RFC3339, updatedStr)
}

// --- In-App Notifications & Delivery History ---

func (s *Store) CreateNotification(ctx context.Context, n *NotificationRecord, maxRetain int) (*NotificationRecord, error) {
	now := time.Now().UTC()
	nowStr := now.Format(time.RFC3339Nano)
	if n.NodeID == "" {
		n.NodeID = "local"
	}
	if n.Severity == "" {
		n.Severity = "warning"
	}
	delivBytes, _ := json.Marshal(n.Deliveries)
	if n.Deliveries == nil {
		delivBytes = []byte("[]")
	}
	res, err := s.db.ExecContext(ctx,
		`INSERT INTO notifications (category, severity, event_key, node_id, title, body, is_read, deliveries_json, created_at)
		 VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)`,
		n.Category, n.Severity, n.EventKey, n.NodeID, n.Title, n.Body, boolInt(n.IsRead), string(delivBytes), nowStr)
	if err != nil {
		return nil, err
	}
	id, err := res.LastInsertId()
	if err != nil {
		return nil, err
	}
	if maxRetain > 0 {
		_, _ = s.db.ExecContext(ctx,
			`DELETE FROM notifications WHERE id NOT IN (SELECT id FROM notifications ORDER BY id DESC LIMIT ?)`,
			maxRetain)
	}
	n.ID = id
	n.CreatedAt = now
	if n.Deliveries == nil {
		n.Deliveries = []ChannelDeliveryLog{}
	}
	return n, nil
}

func (s *Store) UpdateNotificationDeliveries(ctx context.Context, id int64, deliveries []ChannelDeliveryLog) error {
	b, _ := json.Marshal(deliveries)
	if deliveries == nil {
		b = []byte("[]")
	}
	_, err := s.db.ExecContext(ctx, `UPDATE notifications SET deliveries_json = ? WHERE id = ?`, string(b), id)
	return err
}

func (s *Store) ListNotifications(ctx context.Context, category string, unreadOnly bool, page, size int) ([]NotificationRecord, int, error) {
	if page < 1 {
		page = 1
	}
	if size < 1 || size > 100 {
		size = 20
	}
	var conds []string
	var args []any
	if c := strings.TrimSpace(category); c != "" {
		conds = append(conds, "category = ?")
		args = append(args, c)
	}
	if unreadOnly {
		conds = append(conds, "is_read = 0")
	}
	where := ""
	if len(conds) > 0 {
		where = "WHERE " + strings.Join(conds, " AND ")
	}

	var total int
	if err := s.db.QueryRowContext(ctx, "SELECT COUNT(*) FROM notifications "+where, args...).Scan(&total); err != nil {
		return nil, 0, err
	}

	qArgs := append([]any{}, args...)
	qArgs = append(qArgs, size, (page-1)*size)
	rows, err := s.db.QueryContext(ctx,
		`SELECT id, category, severity, event_key, node_id, title, body, is_read, deliveries_json, created_at
		 FROM notifications `+where+` ORDER BY id DESC LIMIT ? OFFSET ?`, qArgs...)
	if err != nil {
		return nil, 0, err
	}
	defer rows.Close()

	var out []NotificationRecord
	for rows.Next() {
		var rec NotificationRecord
		var readInt int
		var delivJSON, createdStr string
		if err := rows.Scan(
			&rec.ID, &rec.Category, &rec.Severity, &rec.EventKey, &rec.NodeID,
			&rec.Title, &rec.Body, &readInt, &delivJSON, &createdStr,
		); err != nil {
			return nil, 0, err
		}
		rec.IsRead = readInt != 0
		_ = json.Unmarshal([]byte(delivJSON), &rec.Deliveries)
		if rec.Deliveries == nil {
			rec.Deliveries = []ChannelDeliveryLog{}
		}
		rec.CreatedAt = parseTimeFlexible(createdStr)
		out = append(out, rec)
	}
	return out, total, rows.Err()
}

func (s *Store) CountUnreadNotifications(ctx context.Context) (int, error) {
	var n int
	err := s.db.QueryRowContext(ctx, `SELECT COUNT(*) FROM notifications WHERE is_read = 0`).Scan(&n)
	return n, err
}

func (s *Store) MarkNotificationsRead(ctx context.Context, ids []int64, all bool) error {
	if all {
		_, err := s.db.ExecContext(ctx, `UPDATE notifications SET is_read = 1 WHERE is_read = 0`)
		return err
	}
	for _, id := range ids {
		_, _ = s.db.ExecContext(ctx, `UPDATE notifications SET is_read = 1 WHERE id = ?`, id)
	}
	return nil
}

func (s *Store) ClearNotifications(ctx context.Context) error {
	_, err := s.db.ExecContext(ctx, `DELETE FROM notifications`)
	return err
}

func (s *Store) GetLastNotificationByEventKey(ctx context.Context, eventKey string) (*NotificationRecord, error) {
	if strings.TrimSpace(eventKey) == "" {
		return nil, ErrNotFound
	}
	var rec NotificationRecord
	var readInt int
	var delivJSON, createdStr string
	err := s.db.QueryRowContext(ctx,
		`SELECT id, category, severity, event_key, node_id, title, body, is_read, deliveries_json, created_at
		 FROM notifications WHERE event_key = ? ORDER BY id DESC LIMIT 1`, eventKey).Scan(
		&rec.ID, &rec.Category, &rec.Severity, &rec.EventKey, &rec.NodeID,
		&rec.Title, &rec.Body, &readInt, &delivJSON, &createdStr,
	)
	if errors.Is(err, sql.ErrNoRows) {
		return nil, ErrNotFound
	}
	if err != nil {
		return nil, err
	}
	rec.IsRead = readInt != 0
	_ = json.Unmarshal([]byte(delivJSON), &rec.Deliveries)
	if rec.Deliveries == nil {
		rec.Deliveries = []ChannelDeliveryLog{}
	}
	rec.CreatedAt = parseTimeFlexible(createdStr)
	return &rec, nil
}

func parseTimeFlexible(s string) time.Time {
	if t, err := time.Parse(time.RFC3339Nano, s); err == nil {
		return t
	}
	t, _ := time.Parse(time.RFC3339, s)
	return t
}
