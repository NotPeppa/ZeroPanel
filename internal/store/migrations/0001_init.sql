-- 0001_init.sql: ZeroPanel unified schema (§13)

CREATE TABLE IF NOT EXISTS users (
    id             INTEGER PRIMARY KEY AUTOINCREMENT,
    username       TEXT NOT NULL UNIQUE,
    password_hash  TEXT NOT NULL,
    totp_secret    TEXT NOT NULL DEFAULT '',
    totp_enabled   INTEGER NOT NULL DEFAULT 0,
    recovery_codes TEXT NOT NULL DEFAULT '',
    created_at     TEXT NOT NULL,
    updated_at     TEXT NOT NULL
);

CREATE TABLE IF NOT EXISTS sessions (
    id            TEXT PRIMARY KEY,
    token_hash    TEXT NOT NULL UNIQUE,
    csrf_token    TEXT NOT NULL,
    user_id       INTEGER NOT NULL REFERENCES users(id) ON DELETE CASCADE,
    ip            TEXT NOT NULL DEFAULT '',
    user_agent    TEXT NOT NULL DEFAULT '',
    created_at    TEXT NOT NULL,
    last_seen_at  TEXT NOT NULL,
    expires_at    TEXT NOT NULL,
    reverified_at TEXT NOT NULL DEFAULT ''
);

CREATE INDEX IF NOT EXISTS idx_sessions_user_id ON sessions(user_id);
CREATE INDEX IF NOT EXISTS idx_sessions_expires_at ON sessions(expires_at);

CREATE TABLE IF NOT EXISTS api_keys (
    id           INTEGER PRIMARY KEY AUTOINCREMENT,
    name         TEXT NOT NULL,
    key_hash     TEXT NOT NULL UNIQUE,
    scopes       TEXT NOT NULL DEFAULT '[]',
    user_id      INTEGER NOT NULL REFERENCES users(id) ON DELETE CASCADE,
    expires_at   TEXT NOT NULL DEFAULT '',
    created_at   TEXT NOT NULL,
    last_used_at TEXT NOT NULL DEFAULT ''
);

CREATE TABLE IF NOT EXISTS settings (
    key        TEXT PRIMARY KEY,
    value      TEXT NOT NULL,
    updated_at TEXT NOT NULL
);

CREATE TABLE IF NOT EXISTS repo_consents (
    repo_id      TEXT PRIMARY KEY,
    consented_by TEXT NOT NULL,
    consented_at TEXT NOT NULL
);

CREATE TABLE IF NOT EXISTS audit_logs (
    id         INTEGER PRIMARY KEY AUTOINCREMENT,
    actor      TEXT NOT NULL,
    ip         TEXT NOT NULL DEFAULT '',
    action     TEXT NOT NULL,
    target     TEXT NOT NULL DEFAULT '',
    result     TEXT NOT NULL,
    detail     TEXT NOT NULL DEFAULT '',
    created_at TEXT NOT NULL
);

CREATE INDEX IF NOT EXISTS idx_audit_logs_created_at ON audit_logs(created_at DESC);

CREATE TABLE IF NOT EXISTS tasks (
    id         TEXT PRIMARY KEY,
    type       TEXT NOT NULL,
    node_id    TEXT NOT NULL DEFAULT 'local',
    status     TEXT NOT NULL,
    progress   INTEGER NOT NULL DEFAULT 0,
    log_path   TEXT NOT NULL DEFAULT '',
    actor      TEXT NOT NULL DEFAULT '',
    error_msg  TEXT NOT NULL DEFAULT '',
    created_at TEXT NOT NULL,
    updated_at TEXT NOT NULL
);

CREATE TABLE IF NOT EXISTS metrics (
    ts           INTEGER PRIMARY KEY,
    cpu_percent  REAL NOT NULL,
    load1        REAL NOT NULL,
    mem_used     INTEGER NOT NULL,
    mem_total    INTEGER NOT NULL,
    mem_percent  REAL NOT NULL,
    disk_used    INTEGER NOT NULL,
    disk_total   INTEGER NOT NULL,
    disk_percent REAL NOT NULL,
    net_rx_bps   INTEGER NOT NULL DEFAULT 0,
    net_tx_bps   INTEGER NOT NULL DEFAULT 0
);

CREATE TABLE IF NOT EXISTS cron_jobs (
    id          INTEGER PRIMARY KEY AUTOINCREMENT,
    name        TEXT NOT NULL,
    schedule    TEXT NOT NULL,
    command     TEXT NOT NULL,
    run_user    TEXT NOT NULL DEFAULT 'root',
    timeout_sec INTEGER NOT NULL DEFAULT 3600,
    enabled     INTEGER NOT NULL DEFAULT 1,
    last_status TEXT NOT NULL DEFAULT '',
    last_run_at TEXT NOT NULL DEFAULT '',
    created_at  TEXT NOT NULL,
    updated_at  TEXT NOT NULL
);

CREATE TABLE IF NOT EXISTS cron_runs (
    id          INTEGER PRIMARY KEY AUTOINCREMENT,
    job_id      INTEGER NOT NULL REFERENCES cron_jobs(id) ON DELETE CASCADE,
    started_at  TEXT NOT NULL,
    finished_at TEXT NOT NULL DEFAULT '',
    duration_ms INTEGER NOT NULL DEFAULT 0,
    exit_code   INTEGER NOT NULL DEFAULT 0,
    status      TEXT NOT NULL,
    output      TEXT NOT NULL DEFAULT ''
);

CREATE INDEX IF NOT EXISTS idx_cron_runs_job_id ON cron_runs(job_id, id DESC);

CREATE TABLE IF NOT EXISTS firewall_rules (
    id         INTEGER PRIMARY KEY AUTOINCREMENT,
    rule_type  TEXT NOT NULL,
    action     TEXT NOT NULL,
    proto      TEXT NOT NULL DEFAULT 'tcp',
    port_range TEXT NOT NULL DEFAULT '',
    source_ip  TEXT NOT NULL DEFAULT '',
    remark     TEXT NOT NULL DEFAULT '',
    created_at TEXT NOT NULL
);

CREATE TABLE IF NOT EXISTS web_server (
    id            INTEGER PRIMARY KEY CHECK (id = 1),
    active_engine TEXT NOT NULL DEFAULT '',
    updated_at    TEXT NOT NULL
);

CREATE TABLE IF NOT EXISTS dns_accounts (
    id              INTEGER PRIMARY KEY AUTOINCREMENT,
    name            TEXT NOT NULL,
    provider        TEXT NOT NULL,
    credentials_enc TEXT NOT NULL,
    created_at      TEXT NOT NULL
);

CREATE TABLE IF NOT EXISTS certificates (
    id                INTEGER PRIMARY KEY AUTOINCREMENT,
    name              TEXT NOT NULL,
    domains           TEXT NOT NULL,
    source            TEXT NOT NULL,
    challenge_type    TEXT NOT NULL DEFAULT 'none',
    dns_account_id    INTEGER NOT NULL DEFAULT 0,
    acme_email        TEXT NOT NULL DEFAULT '',
    acme_directory    TEXT NOT NULL DEFAULT '',
    acct_key_enc      TEXT NOT NULL DEFAULT '',
    cert_path         TEXT NOT NULL,
    key_path          TEXT NOT NULL,
    issuer            TEXT NOT NULL DEFAULT '',
    not_before        TEXT NOT NULL,
    not_after         TEXT NOT NULL,
    auto_renew        INTEGER NOT NULL DEFAULT 0,
    last_renew_status TEXT NOT NULL DEFAULT '',
    last_renew_error  TEXT NOT NULL DEFAULT '',
    created_at        TEXT NOT NULL,
    updated_at        TEXT NOT NULL
);

CREATE TABLE IF NOT EXISTS sites (
    id               INTEGER PRIMARY KEY AUTOINCREMENT,
    name             TEXT NOT NULL,
    domains          TEXT NOT NULL,
    site_type        TEXT NOT NULL,
    root_dir         TEXT NOT NULL DEFAULT '',
    proxy_upstream   TEXT NOT NULL DEFAULT '',
    php_version      TEXT NOT NULL DEFAULT '',
    site_user        TEXT NOT NULL DEFAULT '',
    writable_dirs    TEXT NOT NULL DEFAULT '[]',
    fpm_max_children INTEGER NOT NULL DEFAULT 10,
    app_port         INTEGER NOT NULL DEFAULT 0,
    app_runtime      TEXT NOT NULL DEFAULT '',
    python_runtime   TEXT NOT NULL DEFAULT '',
    app_entry        TEXT NOT NULL DEFAULT '',
    app_args         TEXT NOT NULL DEFAULT '',
    app_env          TEXT NOT NULL DEFAULT '',
    cert_id          INTEGER NOT NULL DEFAULT 0,
    force_https      INTEGER NOT NULL DEFAULT 0,
    http2_enabled    INTEGER NOT NULL DEFAULT 1,
    gzip_enabled     INTEGER NOT NULL DEFAULT 1,
    index_files      TEXT NOT NULL DEFAULT 'index.html index.htm',
    custom_config    TEXT NOT NULL DEFAULT '',
    raw_web_config   TEXT NOT NULL DEFAULT '',
    raw_service_unit TEXT NOT NULL DEFAULT '',
    enabled          INTEGER NOT NULL DEFAULT 1,
    created_at       TEXT NOT NULL,
    updated_at       TEXT NOT NULL
);

CREATE TABLE IF NOT EXISTS site_users (
    username         TEXT PRIMARY KEY,
    uid              INTEGER NOT NULL DEFAULT -1,
    gid              INTEGER NOT NULL DEFAULT -1,
    managed_by_panel INTEGER NOT NULL DEFAULT 1,
    created_at       TEXT NOT NULL
);

CREATE TABLE IF NOT EXISTS php_runtimes (
    version       TEXT PRIMARY KEY,
    installed     INTEGER NOT NULL DEFAULT 0,
    extensions    TEXT NOT NULL DEFAULT '[]',
    ini_overrides TEXT NOT NULL DEFAULT '{}',
    created_at    TEXT NOT NULL,
    updated_at    TEXT NOT NULL
);

CREATE TABLE IF NOT EXISTS language_runtimes (
    id           TEXT PRIMARY KEY,
    lang         TEXT NOT NULL,
    name         TEXT NOT NULL,
    version      TEXT NOT NULL DEFAULT '',
    source       TEXT NOT NULL,
    home_dir     TEXT NOT NULL DEFAULT '',
    binary_path  TEXT NOT NULL,
    package_name TEXT NOT NULL DEFAULT '',
    created_at   TEXT NOT NULL
);

CREATE TABLE IF NOT EXISTS apps (
    id             TEXT PRIMARY KEY,
    name           TEXT NOT NULL,
    category       TEXT NOT NULL DEFAULT 'service',
    recipe_version TEXT NOT NULL DEFAULT '1.0.0',
    install_type   TEXT NOT NULL DEFAULT 'pkg',
    packages_json  TEXT NOT NULL DEFAULT '[]',
    binary_path    TEXT NOT NULL DEFAULT '',
    service_name   TEXT NOT NULL DEFAULT '',
    config_path    TEXT NOT NULL DEFAULT '',
    data_dir       TEXT NOT NULL DEFAULT '',
    params_json    TEXT NOT NULL DEFAULT '{}',
    secrets_enc    TEXT NOT NULL DEFAULT '',
    status         TEXT NOT NULL DEFAULT 'installed',
    installed_at   TEXT NOT NULL,
    updated_at     TEXT NOT NULL
);

CREATE TABLE IF NOT EXISTS databases (
    id         INTEGER PRIMARY KEY AUTOINCREMENT,
    engine     TEXT NOT NULL,
    name       TEXT NOT NULL,
    charset    TEXT NOT NULL DEFAULT 'utf8mb4',
    owner_user TEXT NOT NULL DEFAULT '',
    remark     TEXT NOT NULL DEFAULT '',
    created_at TEXT NOT NULL,
    UNIQUE(engine, name)
);

CREATE TABLE IF NOT EXISTS database_users (
    id             INTEGER PRIMARY KEY AUTOINCREMENT,
    engine         TEXT NOT NULL,
    username       TEXT NOT NULL,
    host           TEXT NOT NULL DEFAULT '127.0.0.1',
    password_enc   TEXT NOT NULL DEFAULT '',
    databases_json TEXT NOT NULL DEFAULT '[]',
    privileges     TEXT NOT NULL DEFAULT 'ALL',
    created_at     TEXT NOT NULL,
    updated_at     TEXT NOT NULL,
    UNIQUE(engine, username, host)
);

CREATE TABLE IF NOT EXISTS nodes (
    id               TEXT PRIMARY KEY,
    name             TEXT NOT NULL,
    address          TEXT NOT NULL DEFAULT '',
    version          TEXT NOT NULL DEFAULT '',
    os_info          TEXT NOT NULL DEFAULT '',
    hostname         TEXT NOT NULL DEFAULT '',
    os               TEXT NOT NULL DEFAULT '',
    arch             TEXT NOT NULL DEFAULT '',
    protocol_version INTEGER NOT NULL DEFAULT 1,
    revoked          INTEGER NOT NULL DEFAULT 0,
    status           TEXT NOT NULL DEFAULT 'offline',
    cert_serial      TEXT NOT NULL DEFAULT '',
    created_at       TEXT NOT NULL,
    last_seen_at     TEXT NOT NULL DEFAULT ''
);

CREATE TABLE IF NOT EXISTS node_join_tokens (
    token_hash   TEXT PRIMARY KEY,
    note         TEXT NOT NULL DEFAULT '',
    expires_at   TEXT NOT NULL,
    used_at      TEXT,
    used_by_node TEXT NOT NULL DEFAULT '',
    created_by   TEXT NOT NULL DEFAULT '',
    created_at   TEXT NOT NULL
);

CREATE TABLE IF NOT EXISTS compose_projects (
    id          INTEGER PRIMARY KEY AUTOINCREMENT,
    name        TEXT NOT NULL UNIQUE,
    dir_path    TEXT NOT NULL,
    compose_yml TEXT NOT NULL,
    env_content TEXT NOT NULL DEFAULT '',
    remark      TEXT NOT NULL DEFAULT '',
    auto_start  INTEGER NOT NULL DEFAULT 1,
    created_at  TEXT NOT NULL,
    updated_at  TEXT NOT NULL
);

CREATE TABLE IF NOT EXISTS notify_channels (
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
);

CREATE TABLE IF NOT EXISTS notifications (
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
);
CREATE INDEX IF NOT EXISTS idx_notifications_created ON notifications(created_at DESC);
CREATE INDEX IF NOT EXISTS idx_notifications_unread ON notifications(is_read, id DESC);
CREATE INDEX IF NOT EXISTS idx_notifications_event_key ON notifications(event_key, created_at DESC);

CREATE TABLE IF NOT EXISTS ftp_users (
    id           INTEGER PRIMARY KEY AUTOINCREMENT,
    username     TEXT NOT NULL UNIQUE,
    password_enc TEXT NOT NULL DEFAULT '',
    root_dir     TEXT NOT NULL,
    writable     INTEGER NOT NULL DEFAULT 1,
    enabled      INTEGER NOT NULL DEFAULT 1,
    remark       TEXT NOT NULL DEFAULT '',
    created_at   TEXT NOT NULL,
    updated_at   TEXT NOT NULL
);

CREATE TABLE IF NOT EXISTS ecs_reports (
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
);
CREATE INDEX IF NOT EXISTS idx_ecs_reports_created ON ecs_reports(created_at DESC);
