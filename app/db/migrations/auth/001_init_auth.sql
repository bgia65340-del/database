-- Turso 01: Auth, Identity, Sessions, IP Tracking, Telegram Link, RBAC, Free Anti-Abuse

CREATE TABLE IF NOT EXISTS schema_migrations (
    version TEXT PRIMARY KEY,
    applied_at TEXT NOT NULL
);

CREATE TABLE IF NOT EXISTS users (
    id TEXT PRIMARY KEY,
    email TEXT NOT NULL UNIQUE COLLATE NOCASE,
    username TEXT NOT NULL UNIQUE COLLATE NOCASE,
    password_hash TEXT NOT NULL,
    role TEXT NOT NULL DEFAULT 'USER' CHECK (role IN ('OWNER', 'ADMIN', 'SUPPORT', 'USER')),
    status TEXT NOT NULL DEFAULT 'ACTIVE' CHECK (status IN ('ACTIVE', 'SUSPENDED', 'LOCKED', 'DELETED')),
    email_verified INTEGER NOT NULL DEFAULT 0,
    totp_secret_enc TEXT,
    totp_enabled INTEGER NOT NULL DEFAULT 0,
    backup_codes_json TEXT,
    telegram_id TEXT UNIQUE,
    telegram_username TEXT,
    telegram_linked_at TEXT,
    register_ip_hash TEXT,
    register_ip_enc TEXT,
    last_login_ip TEXT,
    last_login_ua TEXT,
    last_login_at TEXT,
    free_plan_claimed INTEGER NOT NULL DEFAULT 0,
    free_plan_claimed_at TEXT,
    free_override_approved_by TEXT,
    locale TEXT NOT NULL DEFAULT 'vi',
    theme TEXT NOT NULL DEFAULT 'dark',
    created_at TEXT NOT NULL,
    updated_at TEXT NOT NULL
);

CREATE INDEX IF NOT EXISTS idx_users_role ON users(role);
CREATE INDEX IF NOT EXISTS idx_users_status ON users(status);
CREATE INDEX IF NOT EXISTS idx_users_telegram_id ON users(telegram_id);
CREATE INDEX IF NOT EXISTS idx_users_register_ip_hash ON users(register_ip_hash);

CREATE TABLE IF NOT EXISTS sessions (
    id TEXT PRIMARY KEY,
    user_id TEXT NOT NULL,
    token_hash TEXT NOT NULL UNIQUE,
    csrf_token TEXT NOT NULL,
    ip_address TEXT NOT NULL,
    user_agent TEXT NOT NULL,
    device_label TEXT NOT NULL,
    reauth_verified_at TEXT,
    is_revoked INTEGER NOT NULL DEFAULT 0,
    created_at TEXT NOT NULL,
    last_seen_at TEXT NOT NULL,
    expires_at TEXT NOT NULL,
    FOREIGN KEY (user_id) REFERENCES users(id) ON DELETE CASCADE
);

CREATE INDEX IF NOT EXISTS idx_sessions_user_id ON sessions(user_id);
CREATE INDEX IF NOT EXISTS idx_sessions_expires_at ON sessions(expires_at);

CREATE TABLE IF NOT EXISTS auth_verifications (
    id TEXT PRIMARY KEY,
    user_id TEXT NOT NULL,
    purpose TEXT NOT NULL,
    code_hash TEXT NOT NULL,
    metadata_json TEXT,
    expires_at TEXT NOT NULL,
    used_at TEXT,
    created_at TEXT NOT NULL,
    FOREIGN KEY (user_id) REFERENCES users(id) ON DELETE CASCADE
);

CREATE INDEX IF NOT EXISTS idx_auth_verifications_lookup ON auth_verifications(purpose, code_hash);
CREATE INDEX IF NOT EXISTS idx_auth_verifications_user ON auth_verifications(user_id, purpose);

CREATE TABLE IF NOT EXISTS login_attempts (
    id TEXT PRIMARY KEY,
    identifier_hash TEXT NOT NULL,
    ip_address TEXT NOT NULL,
    user_agent TEXT NOT NULL,
    success INTEGER NOT NULL DEFAULT 0,
    reason TEXT,
    created_at TEXT NOT NULL
);

CREATE INDEX IF NOT EXISTS idx_login_attempts_id_time ON login_attempts(identifier_hash, created_at);
CREATE INDEX IF NOT EXISTS idx_login_attempts_ip_time ON login_attempts(ip_address, created_at);

CREATE TABLE IF NOT EXISTS ip_registry (
    ip_address TEXT PRIMARY KEY,
    status TEXT NOT NULL DEFAULT 'NORMAL' CHECK (status IN ('NORMAL', 'WATCHLIST', 'BLOCKED', 'ALLOWLISTED')),
    accounts_count INTEGER NOT NULL DEFAULT 0,
    free_claims_count INTEGER NOT NULL DEFAULT 0,
    note TEXT,
    updated_by TEXT,
    created_at TEXT NOT NULL,
    updated_at TEXT NOT NULL
);

CREATE TABLE IF NOT EXISTS free_claim_history (
    id TEXT PRIMARY KEY,
    user_id TEXT NOT NULL,
    telegram_id TEXT,
    ip_address TEXT NOT NULL,
    status TEXT NOT NULL CHECK (status IN ('GRANTED', 'DENIED', 'PENDING_REVIEW', 'APPROVED_OVERRIDE')),
    reason TEXT,
    reviewed_by TEXT,
    reviewed_at TEXT,
    created_at TEXT NOT NULL
);

CREATE INDEX IF NOT EXISTS idx_free_claim_tg ON free_claim_history(telegram_id);
CREATE INDEX IF NOT EXISTS idx_free_claim_ip ON free_claim_history(ip_address);
CREATE INDEX IF NOT EXISTS idx_free_claim_user ON free_claim_history(user_id);
