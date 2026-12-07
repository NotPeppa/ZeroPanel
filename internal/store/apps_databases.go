package store

import (
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"time"
)

type AppRecord struct {
	ID            string            `json:"id"`
	Name          string            `json:"name"`
	Category      string            `json:"category"`
	RecipeVersion string            `json:"recipe_version"`
	InstallType   string            `json:"install_type"`
	Packages      []string          `json:"packages"`
	BinaryPath    string            `json:"binary_path"`
	ServiceName   string            `json:"service_name"`
	ConfigPath    string            `json:"config_path"`
	DataDir       string            `json:"data_dir"`
	Params        map[string]string `json:"params"`
	SecretsEnc    string            `json:"-"`
	Status        string            `json:"status"`
	InstalledAt   time.Time         `json:"installed_at"`
	UpdatedAt     time.Time         `json:"updated_at"`
}

type DatabaseRecord struct {
	ID        int64     `json:"id"`
	Engine    string    `json:"engine"`
	Name      string    `json:"name"`
	Charset   string    `json:"charset"`
	OwnerUser string    `json:"owner_user"`
	Remark    string    `json:"remark"`
	CreatedAt time.Time `json:"created_at"`
}

type DatabaseUserRecord struct {
	ID          int64     `json:"id"`
	Engine      string    `json:"engine"`
	Username    string    `json:"username"`
	Host        string    `json:"host"`
	PasswordEnc string    `json:"-"`
	Databases   []string  `json:"databases"`
	Privileges  string    `json:"privileges"`
	CreatedAt   time.Time `json:"created_at"`
	UpdatedAt   time.Time `json:"updated_at"`
}

// --- Installed Apps (§13 & §14) ---

func (s *Store) UpsertApp(ctx context.Context, a *AppRecord) error {
	nowStr := time.Now().UTC().Format(time.RFC3339)
	pkgsBytes, _ := json.Marshal(a.Packages)
	if a.Packages == nil {
		pkgsBytes = []byte("[]")
	}
	paramsBytes, _ := json.Marshal(a.Params)
	if a.Params == nil {
		paramsBytes = []byte("{}")
	}
	_, err := s.db.ExecContext(ctx,
		`INSERT INTO apps (
		   id, name, category, recipe_version, install_type, packages_json, binary_path,
		   service_name, config_path, data_dir, params_json, secrets_enc, status, installed_at, updated_at
		 ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
		 ON CONFLICT(id) DO UPDATE SET
		   name = excluded.name,
		   category = excluded.category,
		   recipe_version = excluded.recipe_version,
		   install_type = excluded.install_type,
		   packages_json = excluded.packages_json,
		   binary_path = excluded.binary_path,
		   service_name = excluded.service_name,
		   config_path = excluded.config_path,
		   data_dir = excluded.data_dir,
		   params_json = excluded.params_json,
		   secrets_enc = excluded.secrets_enc,
		   status = excluded.status,
		   updated_at = excluded.updated_at`,
		a.ID, a.Name, a.Category, a.RecipeVersion, a.InstallType, string(pkgsBytes), a.BinaryPath,
		a.ServiceName, a.ConfigPath, a.DataDir, string(paramsBytes), a.SecretsEnc, a.Status, nowStr, nowStr)
	return err
}

func (s *Store) GetApp(ctx context.Context, id string) (*AppRecord, error) {
	var rec AppRecord
	var pkgsJSON, paramsJSON, instStr, updStr string
	err := s.db.QueryRowContext(ctx,
		`SELECT id, name, category, recipe_version, install_type, packages_json, binary_path,
		        service_name, config_path, data_dir, params_json, secrets_enc, status, installed_at, updated_at
		 FROM apps WHERE id = ?`, id).Scan(
		&rec.ID, &rec.Name, &rec.Category, &rec.RecipeVersion, &rec.InstallType, &pkgsJSON, &rec.BinaryPath,
		&rec.ServiceName, &rec.ConfigPath, &rec.DataDir, &paramsJSON, &rec.SecretsEnc, &rec.Status, &instStr, &updStr)
	if errors.Is(err, sql.ErrNoRows) {
		return nil, ErrNotFound
	}
	if err != nil {
		return nil, err
	}
	_ = json.Unmarshal([]byte(pkgsJSON), &rec.Packages)
	_ = json.Unmarshal([]byte(paramsJSON), &rec.Params)
	if rec.Params == nil {
		rec.Params = map[string]string{}
	}
	rec.InstalledAt, _ = time.Parse(time.RFC3339, instStr)
	rec.UpdatedAt, _ = time.Parse(time.RFC3339, updStr)
	return &rec, nil
}

func (s *Store) ListApps(ctx context.Context) ([]AppRecord, error) {
	rows, err := s.db.QueryContext(ctx,
		`SELECT id, name, category, recipe_version, install_type, packages_json, binary_path,
		        service_name, config_path, data_dir, params_json, secrets_enc, status, installed_at, updated_at
		 FROM apps ORDER BY id ASC`)
	if err != nil {
		return nil, err
	}
	defer rows.Close()

	var out []AppRecord
	for rows.Next() {
		var rec AppRecord
		var pkgsJSON, paramsJSON, instStr, updStr string
		if err := rows.Scan(
			&rec.ID, &rec.Name, &rec.Category, &rec.RecipeVersion, &rec.InstallType, &pkgsJSON, &rec.BinaryPath,
			&rec.ServiceName, &rec.ConfigPath, &rec.DataDir, &paramsJSON, &rec.SecretsEnc, &rec.Status, &instStr, &updStr,
		); err != nil {
			return nil, err
		}
		_ = json.Unmarshal([]byte(pkgsJSON), &rec.Packages)
		_ = json.Unmarshal([]byte(paramsJSON), &rec.Params)
		if rec.Params == nil {
			rec.Params = map[string]string{}
		}
		rec.InstalledAt, _ = time.Parse(time.RFC3339, instStr)
		rec.UpdatedAt, _ = time.Parse(time.RFC3339, updStr)
		out = append(out, rec)
	}
	return out, rows.Err()
}

func (s *Store) DeleteApp(ctx context.Context, id string) error {
	_, err := s.db.ExecContext(ctx, `DELETE FROM apps WHERE id = ?`, id)
	return err
}

// --- Managed Databases & Database Users (§9 & §13) ---

func (s *Store) CreateDatabase(ctx context.Context, d *DatabaseRecord) (*DatabaseRecord, error) {
	nowStr := time.Now().UTC().Format(time.RFC3339)
	res, err := s.db.ExecContext(ctx,
		`INSERT INTO databases (engine, name, charset, owner_user, remark, created_at)
		 VALUES (?, ?, ?, ?, ?, ?)`,
		d.Engine, d.Name, d.Charset, d.OwnerUser, d.Remark, nowStr)
	if err != nil {
		return nil, err
	}
	id, err := res.LastInsertId()
	if err != nil {
		return nil, err
	}
	return s.GetDatabase(ctx, id)
}

func (s *Store) GetDatabase(ctx context.Context, id int64) (*DatabaseRecord, error) {
	var rec DatabaseRecord
	var createdStr string
	err := s.db.QueryRowContext(ctx,
		`SELECT id, engine, name, charset, owner_user, remark, created_at
		 FROM databases WHERE id = ?`, id).Scan(
		&rec.ID, &rec.Engine, &rec.Name, &rec.Charset, &rec.OwnerUser, &rec.Remark, &createdStr)
	if errors.Is(err, sql.ErrNoRows) {
		return nil, ErrNotFound
	}
	if err != nil {
		return nil, err
	}
	rec.CreatedAt, _ = time.Parse(time.RFC3339, createdStr)
	return &rec, nil
}

func (s *Store) ListDatabases(ctx context.Context, engine string) ([]DatabaseRecord, error) {
	var (
		rows *sql.Rows
		err  error
	)
	if engine != "" {
		rows, err = s.db.QueryContext(ctx,
			`SELECT id, engine, name, charset, owner_user, remark, created_at
			 FROM databases WHERE engine = ? ORDER BY id DESC`, engine)
	} else {
		rows, err = s.db.QueryContext(ctx,
			`SELECT id, engine, name, charset, owner_user, remark, created_at
			 FROM databases ORDER BY id DESC`)
	}
	if err != nil {
		return nil, err
	}
	defer rows.Close()

	var out []DatabaseRecord
	for rows.Next() {
		var rec DatabaseRecord
		var createdStr string
		if err := rows.Scan(&rec.ID, &rec.Engine, &rec.Name, &rec.Charset, &rec.OwnerUser, &rec.Remark, &createdStr); err != nil {
			return nil, err
		}
		rec.CreatedAt, _ = time.Parse(time.RFC3339, createdStr)
		out = append(out, rec)
	}
	return out, rows.Err()
}

func (s *Store) DeleteDatabase(ctx context.Context, id int64) error {
	res, err := s.db.ExecContext(ctx, `DELETE FROM databases WHERE id = ?`, id)
	if err != nil {
		return err
	}
	n, _ := res.RowsAffected()
	if n == 0 {
		return ErrNotFound
	}
	return nil
}

func (s *Store) CreateDatabaseUser(ctx context.Context, u *DatabaseUserRecord) (*DatabaseUserRecord, error) {
	nowStr := time.Now().UTC().Format(time.RFC3339)
	dbsBytes, _ := json.Marshal(u.Databases)
	if u.Databases == nil {
		dbsBytes = []byte("[]")
	}
	res, err := s.db.ExecContext(ctx,
		`INSERT INTO database_users (engine, username, host, password_enc, databases_json, privileges, created_at, updated_at)
		 VALUES (?, ?, ?, ?, ?, ?, ?, ?)`,
		u.Engine, u.Username, u.Host, u.PasswordEnc, string(dbsBytes), u.Privileges, nowStr, nowStr)
	if err != nil {
		return nil, err
	}
	id, err := res.LastInsertId()
	if err != nil {
		return nil, err
	}
	return s.GetDatabaseUser(ctx, id)
}

func (s *Store) GetDatabaseUser(ctx context.Context, id int64) (*DatabaseUserRecord, error) {
	var rec DatabaseUserRecord
	var dbsJSON, createdStr, updatedStr string
	err := s.db.QueryRowContext(ctx,
		`SELECT id, engine, username, host, password_enc, databases_json, privileges, created_at, updated_at
		 FROM database_users WHERE id = ?`, id).Scan(
		&rec.ID, &rec.Engine, &rec.Username, &rec.Host, &rec.PasswordEnc, &dbsJSON, &rec.Privileges, &createdStr, &updatedStr)
	if errors.Is(err, sql.ErrNoRows) {
		return nil, ErrNotFound
	}
	if err != nil {
		return nil, err
	}
	_ = json.Unmarshal([]byte(dbsJSON), &rec.Databases)
	if rec.Databases == nil {
		rec.Databases = []string{}
	}
	rec.CreatedAt, _ = time.Parse(time.RFC3339, createdStr)
	rec.UpdatedAt, _ = time.Parse(time.RFC3339, updatedStr)
	return &rec, nil
}

func (s *Store) ListDatabaseUsers(ctx context.Context, engine string) ([]DatabaseUserRecord, error) {
	var (
		rows *sql.Rows
		err  error
	)
	if engine != "" {
		rows, err = s.db.QueryContext(ctx,
			`SELECT id, engine, username, host, password_enc, databases_json, privileges, created_at, updated_at
			 FROM database_users WHERE engine = ? ORDER BY id DESC`, engine)
	} else {
		rows, err = s.db.QueryContext(ctx,
			`SELECT id, engine, username, host, password_enc, databases_json, privileges, created_at, updated_at
			 FROM database_users ORDER BY id DESC`)
	}
	if err != nil {
		return nil, err
	}
	defer rows.Close()

	var out []DatabaseUserRecord
	for rows.Next() {
		var rec DatabaseUserRecord
		var dbsJSON, createdStr, updatedStr string
		if err := rows.Scan(&rec.ID, &rec.Engine, &rec.Username, &rec.Host, &rec.PasswordEnc, &dbsJSON, &rec.Privileges, &createdStr, &updatedStr); err != nil {
			return nil, err
		}
		_ = json.Unmarshal([]byte(dbsJSON), &rec.Databases)
		if rec.Databases == nil {
			rec.Databases = []string{}
		}
		rec.CreatedAt, _ = time.Parse(time.RFC3339, createdStr)
		rec.UpdatedAt, _ = time.Parse(time.RFC3339, updatedStr)
		out = append(out, rec)
	}
	return out, rows.Err()
}

func (s *Store) UpdateDatabaseUserPassword(ctx context.Context, id int64, passwordEnc string) error {
	nowStr := time.Now().UTC().Format(time.RFC3339)
	res, err := s.db.ExecContext(ctx,
		`UPDATE database_users SET password_enc = ?, updated_at = ? WHERE id = ?`,
		passwordEnc, nowStr, id)
	if err != nil {
		return err
	}
	n, _ := res.RowsAffected()
	if n == 0 {
		return ErrNotFound
	}
	return nil
}

func (s *Store) DeleteDatabaseUser(ctx context.Context, id int64) error {
	res, err := s.db.ExecContext(ctx, `DELETE FROM database_users WHERE id = ?`, id)
	if err != nil {
		return err
	}
	n, _ := res.RowsAffected()
	if n == 0 {
		return ErrNotFound
	}
	return nil
}
