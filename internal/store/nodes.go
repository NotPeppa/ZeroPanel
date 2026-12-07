package store

import (
	"context"
	"database/sql"
	"errors"
	"time"
)

type NodeRecord struct {
	ID              string     `json:"id"`
	Name            string     `json:"name"`
	Hostname        string     `json:"hostname"`
	OS              string     `json:"os"`
	Arch            string     `json:"arch"`
	Version         string     `json:"version"`
	ProtocolVersion int        `json:"protocol_version"`
	Address         string     `json:"address"`
	CertSerial      string     `json:"cert_serial"`
	Revoked         bool       `json:"revoked"`
	LastSeenAt      *time.Time `json:"last_seen_at,omitempty"`
	CreatedAt       time.Time  `json:"created_at"`
}

type JoinTokenRecord struct {
	TokenHash  string     `json:"-"`
	Note       string     `json:"note"`
	ExpiresAt  time.Time  `json:"expires_at"`
	UsedAt     *time.Time `json:"used_at,omitempty"`
	UsedByNode string     `json:"used_by_node"`
	CreatedBy  string     `json:"created_by"`
	CreatedAt  time.Time  `json:"created_at"`
}

func (s *Store) CreateJoinToken(ctx context.Context, tokenHash, note, createdBy string, expiresAt time.Time) error {
	nowStr := time.Now().UTC().Format(time.RFC3339)
	_, err := s.db.ExecContext(ctx,
		`INSERT INTO node_join_tokens (token_hash, note, expires_at, created_by, created_at)
		 VALUES (?, ?, ?, ?, ?)`,
		tokenHash, note, expiresAt.UTC().Format(time.RFC3339), createdBy, nowStr)
	return err
}

// ConsumeJoinToken atomically validates and consumes a single-use 15-minute enrollment token (§15.2).
func (s *Store) ConsumeJoinToken(ctx context.Context, tokenHash, nodeID string, now time.Time) error {
	_, err := s.ConsumeJoinTokenReturningNote(ctx, tokenHash, nodeID, now)
	return err
}

// ConsumeJoinTokenReturningNote atomically consumes the join token and returns any user-configured note so it can seed nodes.name.
func (s *Store) ConsumeJoinTokenReturningNote(ctx context.Context, tokenHash, nodeID string, now time.Time) (string, error) {
	nowStr := now.UTC().Format(time.RFC3339)
	res, err := s.db.ExecContext(ctx,
		`UPDATE node_join_tokens
		 SET used_at = ?, used_by_node = ?
		 WHERE token_hash = ? AND (used_at IS NULL OR used_at = '') AND expires_at > ?`,
		nowStr, nodeID, tokenHash, nowStr)
	if err != nil {
		return "", err
	}
	n, _ := res.RowsAffected()
	if n == 0 {
		return "", errors.New("接入令牌无效、已被使用或已过期（有效期 15 分钟）")
	}
	var note string
	_ = s.db.QueryRowContext(ctx, `SELECT note FROM node_join_tokens WHERE token_hash = ?`, tokenHash).Scan(&note)
	return note, nil
}

func (s *Store) UpsertNode(ctx context.Context, n *NodeRecord) error {
	nowStr := time.Now().UTC().Format(time.RFC3339)
	lastSeen := ""
	if n.LastSeenAt != nil {
		lastSeen = n.LastSeenAt.UTC().Format(time.RFC3339)
	}
	revInt := 0
	if n.Revoked {
		revInt = 1
	}
	_, err := s.db.ExecContext(ctx,
		`INSERT INTO nodes (
		   id, name, hostname, os, arch, version, protocol_version, address, cert_serial, revoked, last_seen_at, created_at
		 ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
		 ON CONFLICT(id) DO UPDATE SET
		   name = excluded.name,
		   hostname = excluded.hostname,
		   os = excluded.os,
		   arch = excluded.arch,
		   version = excluded.version,
		   protocol_version = excluded.protocol_version,
		   address = excluded.address,
		   cert_serial = excluded.cert_serial,
		   revoked = excluded.revoked,
		   last_seen_at = CASE WHEN excluded.last_seen_at != '' THEN excluded.last_seen_at ELSE nodes.last_seen_at END`,
		n.ID, n.Name, n.Hostname, n.OS, n.Arch, n.Version, n.ProtocolVersion, n.Address, n.CertSerial, revInt, lastSeen, nowStr)
	return err
}

func (s *Store) GetNode(ctx context.Context, id string) (*NodeRecord, error) {
	var rec NodeRecord
	var revInt int
	var lastSeenStr sql.NullString
	var createdStr string
	err := s.db.QueryRowContext(ctx,
		`SELECT id, name, hostname, os, arch, version, protocol_version, address, cert_serial, revoked, last_seen_at, created_at
		 FROM nodes WHERE id = ?`, id).Scan(
		&rec.ID, &rec.Name, &rec.Hostname, &rec.OS, &rec.Arch, &rec.Version,
		&rec.ProtocolVersion, &rec.Address, &rec.CertSerial, &revInt, &lastSeenStr, &createdStr)
	if errors.Is(err, sql.ErrNoRows) {
		return nil, ErrNotFound
	}
	if err != nil {
		return nil, err
	}
	rec.Revoked = revInt != 0
	if lastSeenStr.Valid && lastSeenStr.String != "" {
		if t, err := time.Parse(time.RFC3339, lastSeenStr.String); err == nil {
			rec.LastSeenAt = &t
		}
	}
	rec.CreatedAt, _ = time.Parse(time.RFC3339, createdStr)
	return &rec, nil
}

func (s *Store) ListNodes(ctx context.Context) ([]NodeRecord, error) {
	rows, err := s.db.QueryContext(ctx,
		`SELECT id, name, hostname, os, arch, version, protocol_version, address, cert_serial, revoked, last_seen_at, created_at
		 FROM nodes WHERE revoked = 0 ORDER BY created_at ASC`)
	if err != nil {
		return nil, err
	}
	defer rows.Close()

	var out []NodeRecord
	for rows.Next() {
		var rec NodeRecord
		var revInt int
		var lastSeenStr sql.NullString
		var createdStr string
		if err := rows.Scan(
			&rec.ID, &rec.Name, &rec.Hostname, &rec.OS, &rec.Arch, &rec.Version,
			&rec.ProtocolVersion, &rec.Address, &rec.CertSerial, &revInt, &lastSeenStr, &createdStr,
		); err != nil {
			return nil, err
		}
		rec.Revoked = revInt != 0
		if lastSeenStr.Valid && lastSeenStr.String != "" {
			if t, err := time.Parse(time.RFC3339, lastSeenStr.String); err == nil {
				rec.LastSeenAt = &t
			}
		}
		rec.CreatedAt, _ = time.Parse(time.RFC3339, createdStr)
		out = append(out, rec)
	}
	return out, rows.Err()
}

func (s *Store) TouchNodeSeen(ctx context.Context, id, address, versionStr string) error {
	nowStr := time.Now().UTC().Format(time.RFC3339)
	if versionStr != "" {
		_, err := s.db.ExecContext(ctx,
			`UPDATE nodes SET last_seen_at = ?, address = ?, version = ? WHERE id = ?`,
			nowStr, address, versionStr, id)
		return err
	}
	_, err := s.db.ExecContext(ctx,
		`UPDATE nodes SET last_seen_at = ?, address = ? WHERE id = ?`,
		nowStr, address, id)
	return err
}

// UpdateNodeName updates only the panel display alias of an enrolled Agent node without altering its underlying OS hostname.
func (s *Store) UpdateNodeName(ctx context.Context, id, name string) error {
	res, err := s.db.ExecContext(ctx, `UPDATE nodes SET name = ? WHERE id = ? AND revoked = 0`, name, id)
	if err != nil {
		return err
	}
	if n, _ := res.RowsAffected(); n == 0 {
		return ErrNotFound
	}
	return nil
}

// RevokeNode marks a node's client certificate revoked so it cannot reconnect (§15.4).
func (s *Store) RevokeNode(ctx context.Context, id string) error {
	res, err := s.db.ExecContext(ctx, `UPDATE nodes SET revoked = 1 WHERE id = ?`, id)
	if err != nil {
		return err
	}
	n, _ := res.RowsAffected()
	if n == 0 {
		return ErrNotFound
	}
	return nil
}
