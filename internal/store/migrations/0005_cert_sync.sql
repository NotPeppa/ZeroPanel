ALTER TABLE certificates ADD COLUMN sync_source_key TEXT NOT NULL DEFAULT '';

CREATE INDEX IF NOT EXISTS idx_certificates_sync_source_key ON certificates(sync_source_key);

CREATE TABLE IF NOT EXISTS cert_sync_targets (
    cert_id        INTEGER NOT NULL,
    node_id        TEXT NOT NULL,
    auto_sync      INTEGER NOT NULL DEFAULT 1,
    remote_cert_id INTEGER NOT NULL DEFAULT 0,
    last_status    TEXT NOT NULL DEFAULT '',
    last_error     TEXT NOT NULL DEFAULT '',
    last_synced_at TEXT NOT NULL DEFAULT '',
    updated_at     TEXT NOT NULL,
    PRIMARY KEY (cert_id, node_id),
    FOREIGN KEY (cert_id) REFERENCES certificates(id) ON DELETE CASCADE
);

CREATE INDEX IF NOT EXISTS idx_cert_sync_targets_cert_id ON cert_sync_targets(cert_id);
