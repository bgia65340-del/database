-- Turso 03: System Metadata, 7+ Customer Turso Sources, Customer Databases, API Tokens,
-- Quota Usage, Backups, Restore Codes, Durable Task Queue, Config, Security & Audit Logs

CREATE TABLE IF NOT EXISTS schema_migrations (
    version TEXT PRIMARY KEY,
    applied_at TEXT NOT NULL
);

CREATE TABLE IF NOT EXISTS turso_sources (
    id TEXT PRIMARY KEY,
    code TEXT NOT NULL UNIQUE,
    name TEXT NOT NULL,
    org_slug TEXT NOT NULL,
    group_name TEXT NOT NULL DEFAULT 'default',
    api_base_url TEXT NOT NULL DEFAULT 'https://api.turso.tech',
    platform_token_enc TEXT,
    group_token_enc TEXT,
    provider_mode TEXT NOT NULL DEFAULT 'TURSO_CLOUD' CHECK (provider_mode IN ('TURSO_CLOUD', 'LOCAL_SQLITE')),
    commercial_verified INTEGER NOT NULL DEFAULT 0,
    can_create_databases INTEGER NOT NULL DEFAULT 1,
    total_storage_mb INTEGER NOT NULL DEFAULT 9216,
    used_storage_mb REAL NOT NULL DEFAULT 0,
    committed_storage_mb INTEGER NOT NULL DEFAULT 0,
    max_databases INTEGER NOT NULL DEFAULT 100,
    database_count INTEGER NOT NULL DEFAULT 0,
    rows_read_capacity INTEGER NOT NULL DEFAULT 1000000000,
    rows_read_used INTEGER NOT NULL DEFAULT 0,
    rows_written_capacity INTEGER NOT NULL DEFAULT 25000000,
    rows_written_used INTEGER NOT NULL DEFAULT 0,
    connection_status TEXT NOT NULL DEFAULT 'UNKNOWN' CHECK (connection_status IN ('HEALTHY', 'DEGRADED', 'UNREACHABLE', 'UNKNOWN')),
    status TEXT NOT NULL DEFAULT 'ACTIVE' CHECK (status IN ('ACTIVE', 'FULL', 'MAINTENANCE', 'OFFLINE', 'DRAINING')),
    provisioning_enabled INTEGER NOT NULL DEFAULT 1,
    last_health_check_at TEXT,
    last_error TEXT,
    created_by TEXT,
    created_at TEXT NOT NULL,
    updated_at TEXT NOT NULL
);

CREATE INDEX IF NOT EXISTS idx_turso_sources_status ON turso_sources(status, provisioning_enabled);

CREATE TABLE IF NOT EXISTS customer_databases (
    id TEXT PRIMARY KEY,
    user_id TEXT NOT NULL,
    source_id TEXT NOT NULL,
    name TEXT NOT NULL,
    remote_db_name TEXT NOT NULL UNIQUE,
    remote_hostname_enc TEXT NOT NULL,
    remote_rw_token_enc TEXT NOT NULL,
    remote_ro_token_enc TEXT NOT NULL,
    status TEXT NOT NULL DEFAULT 'ACTIVE' CHECK (
        status IN (
            'ACTIVE',
            'READ_ONLY_QUOTA',
            'STORAGE_FULL',
            'EXPIRED_LOCKED',
            'BACKING_UP',
            'GRACE_RETENTION',
            'RESTORING',
            'DELETED'
        )
    ),
    storage_bytes_used INTEGER NOT NULL DEFAULT 0,
    rows_read_total INTEGER NOT NULL DEFAULT 0,
    rows_written_total INTEGER NOT NULL DEFAULT 0,
    rows_returned_total INTEGER NOT NULL DEFAULT 0,
    requests_total INTEGER NOT NULL DEFAULT 0,
    query_history_enabled INTEGER NOT NULL DEFAULT 1,
    retention_until TEXT,
    created_at TEXT NOT NULL,
    updated_at TEXT NOT NULL,
    deleted_at TEXT,
    FOREIGN KEY (source_id) REFERENCES turso_sources(id)
);

CREATE INDEX IF NOT EXISTS idx_cust_db_user ON customer_databases(user_id, status);
CREATE INDEX IF NOT EXISTS idx_cust_db_source ON customer_databases(source_id, status);
CREATE INDEX IF NOT EXISTS idx_cust_db_retention ON customer_databases(status, retention_until);

CREATE TABLE IF NOT EXISTS api_tokens (
    id TEXT PRIMARY KEY,
    user_id TEXT NOT NULL,
    name TEXT NOT NULL,
    prefix TEXT NOT NULL,
    token_hash TEXT NOT NULL UNIQUE,
    permission TEXT NOT NULL CHECK (permission IN ('READ_ONLY', 'READ_WRITE')),
    allowed_db_ids_json TEXT,
    allowed_ips_json TEXT,
    expires_at TEXT,
    revoked_at TEXT,
    last_used_at TEXT,
    created_at TEXT NOT NULL
);

CREATE INDEX IF NOT EXISTS idx_api_tokens_user ON api_tokens(user_id, revoked_at);
CREATE INDEX IF NOT EXISTS idx_api_tokens_hash ON api_tokens(token_hash);

CREATE TABLE IF NOT EXISTS quota_usage (
    user_id TEXT PRIMARY KEY,
    subscription_id TEXT NOT NULL,
    cycle_start TEXT NOT NULL,
    cycle_end TEXT NOT NULL,
    rows_read INTEGER NOT NULL DEFAULT 0,
    rows_written INTEGER NOT NULL DEFAULT 0,
    rows_returned INTEGER NOT NULL DEFAULT 0,
    api_requests INTEGER NOT NULL DEFAULT 0,
    storage_bytes INTEGER NOT NULL DEFAULT 0,
    bytes_transferred INTEGER NOT NULL DEFAULT 0,
    warn_85_sent INTEGER NOT NULL DEFAULT 0,
    warn_95_sent INTEGER NOT NULL DEFAULT 0,
    warn_100_sent INTEGER NOT NULL DEFAULT 0,
    last_synced_at TEXT NOT NULL
);

CREATE TABLE IF NOT EXISTS quota_events (
    id TEXT PRIMARY KEY,
    user_id TEXT NOT NULL,
    db_id TEXT NOT NULL,
    bucket_hour TEXT NOT NULL,
    rows_read INTEGER NOT NULL DEFAULT 0,
    rows_written INTEGER NOT NULL DEFAULT 0,
    rows_returned INTEGER NOT NULL DEFAULT 0,
    api_requests INTEGER NOT NULL DEFAULT 0,
    total_latency_ms REAL NOT NULL DEFAULT 0,
    UNIQUE(user_id, db_id, bucket_hour)
);

CREATE INDEX IF NOT EXISTS idx_quota_events_user_hour ON quota_events(user_id, bucket_hour);

CREATE TABLE IF NOT EXISTS query_history (
    id TEXT PRIMARY KEY,
    user_id TEXT NOT NULL,
    db_id TEXT NOT NULL,
    sql_preview TEXT NOT NULL,
    statement_kind TEXT NOT NULL,
    status TEXT NOT NULL,
    duration_ms REAL NOT NULL DEFAULT 0,
    rows_read INTEGER NOT NULL DEFAULT 0,
    rows_written INTEGER NOT NULL DEFAULT 0,
    rows_returned INTEGER NOT NULL DEFAULT 0,
    created_at TEXT NOT NULL
);

CREATE INDEX IF NOT EXISTS idx_query_history_db ON query_history(db_id, created_at);

CREATE TABLE IF NOT EXISTS backups (
    id TEXT PRIMARY KEY,
    user_id TEXT NOT NULL,
    db_id TEXT NOT NULL,
    db_name TEXT NOT NULL,
    trigger_type TEXT NOT NULL CHECK (trigger_type IN ('MANUAL', 'EXPIRY_AUTO', 'PRE_RESTORE')),
    status TEXT NOT NULL CHECK (
        status IN (
            'QUEUED',
            'RUNNING',
            'VERIFYING',
            'ENCRYPTED',
            'DELIVERED',
            'VERIFIED_RESTORABLE',
            'FAILED'
        )
    ),
    storage_backend TEXT NOT NULL,
    telegram_chat_id TEXT,
    telegram_message_id TEXT,
    telegram_file_id TEXT,
    storage_object_key TEXT,
    chunk_manifest_json TEXT,
    sha256_checksum TEXT,
    plain_size_bytes INTEGER NOT NULL DEFAULT 0,
    encrypted_size_bytes INTEGER NOT NULL DEFAULT 0,
    encryption_key_id TEXT,
    wrapped_dek_enc TEXT,
    restore_verified INTEGER NOT NULL DEFAULT 0,
    download_token_hash TEXT,
    download_expires_at TEXT,
    retention_until TEXT,
    retry_count INTEGER NOT NULL DEFAULT 0,
    last_error TEXT,
    created_at TEXT NOT NULL,
    completed_at TEXT
);

CREATE INDEX IF NOT EXISTS idx_backups_user ON backups(user_id, created_at);
CREATE INDEX IF NOT EXISTS idx_backups_db ON backups(db_id, status);
CREATE INDEX IF NOT EXISTS idx_backups_tg_msg ON backups(telegram_chat_id, telegram_message_id);

CREATE TABLE IF NOT EXISTS restore_codes (
    id TEXT PRIMARY KEY,
    user_id TEXT NOT NULL,
    subscription_id TEXT NOT NULL,
    code_hash TEXT NOT NULL UNIQUE,
    code_prefix TEXT NOT NULL,
    expires_at TEXT NOT NULL,
    used_at TEXT,
    used_backup_id TEXT,
    created_at TEXT NOT NULL
);

CREATE INDEX IF NOT EXISTS idx_restore_codes_user ON restore_codes(user_id, expires_at);

CREATE TABLE IF NOT EXISTS task_queue (
    id TEXT PRIMARY KEY,
    task_type TEXT NOT NULL,
    idempotency_key TEXT NOT NULL UNIQUE,
    payload_json TEXT NOT NULL,
    status TEXT NOT NULL DEFAULT 'PENDING' CHECK (status IN ('PENDING', 'RUNNING', 'COMPLETED', 'FAILED', 'DEAD')),
    attempts INTEGER NOT NULL DEFAULT 0,
    max_attempts INTEGER NOT NULL DEFAULT 5,
    run_after TEXT NOT NULL,
    locked_by TEXT,
    locked_at TEXT,
    last_error TEXT,
    created_at TEXT NOT NULL,
    updated_at TEXT NOT NULL
);

CREATE INDEX IF NOT EXISTS idx_task_queue_poll ON task_queue(status, run_after);

CREATE TABLE IF NOT EXISTS system_config (
    key TEXT PRIMARY KEY,
    value TEXT NOT NULL,
    is_secret INTEGER NOT NULL DEFAULT 0,
    updated_by TEXT,
    updated_at TEXT NOT NULL
);

CREATE TABLE IF NOT EXISTS security_logs (
    id TEXT PRIMARY KEY,
    event_type TEXT NOT NULL,
    severity TEXT NOT NULL CHECK (severity IN ('INFO', 'WARN', 'HIGH', 'CRITICAL')),
    user_id TEXT,
    ip_address TEXT,
    request_id TEXT,
    details_json TEXT NOT NULL,
    created_at TEXT NOT NULL
);

CREATE INDEX IF NOT EXISTS idx_security_logs_time ON security_logs(created_at);
CREATE INDEX IF NOT EXISTS idx_security_logs_severity ON security_logs(severity, created_at);

CREATE TABLE IF NOT EXISTS audit_logs (
    id TEXT PRIMARY KEY,
    actor_id TEXT NOT NULL,
    actor_role TEXT NOT NULL,
    action TEXT NOT NULL,
    target_type TEXT NOT NULL,
    target_id TEXT,
    reason TEXT,
    before_json TEXT,
    after_json TEXT,
    ip_address TEXT,
    request_id TEXT,
    created_at TEXT NOT NULL
);

CREATE INDEX IF NOT EXISTS idx_audit_logs_time ON audit_logs(created_at);
CREATE INDEX IF NOT EXISTS idx_audit_logs_actor ON audit_logs(actor_id, created_at);

CREATE TABLE IF NOT EXISTS announcements (
    id TEXT PRIMARY KEY,
    title TEXT NOT NULL,
    body TEXT NOT NULL,
    level TEXT NOT NULL DEFAULT 'INFO' CHECK (level IN ('INFO', 'WARN', 'CRITICAL', 'MAINTENANCE')),
    is_active INTEGER NOT NULL DEFAULT 1,
    created_by TEXT,
    created_at TEXT NOT NULL,
    updated_at TEXT NOT NULL
);
