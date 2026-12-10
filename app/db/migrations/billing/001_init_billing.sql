-- Turso 02: Billing, Wallets, Plans, Subscriptions, Add-ons, Coupons, Orders, Transactions, Renewals
-- All monetary amounts are strictly INTEGER in VND (never floating-point).

CREATE TABLE IF NOT EXISTS schema_migrations (
    version TEXT PRIMARY KEY,
    applied_at TEXT NOT NULL
);

CREATE TABLE IF NOT EXISTS plans (
    code TEXT PRIMARY KEY,
    name TEXT NOT NULL,
    description_vi TEXT NOT NULL DEFAULT '',
    description_en TEXT NOT NULL DEFAULT '',
    price_vnd INTEGER NOT NULL CHECK (price_vnd >= 0),
    storage_mb INTEGER NOT NULL CHECK (storage_mb > 0),
    rows_read_limit INTEGER NOT NULL CHECK (rows_read_limit > 0),
    rows_written_limit INTEGER NOT NULL CHECK (rows_written_limit > 0),
    max_databases INTEGER NOT NULL CHECK (max_databases > 0),
    max_tokens INTEGER NOT NULL CHECK (max_tokens > 0),
    rate_limit_rps INTEGER NOT NULL CHECK (rate_limit_rps > 0),
    duration_days INTEGER NOT NULL CHECK (duration_days > 0),
    is_active INTEGER NOT NULL DEFAULT 1,
    is_public INTEGER NOT NULL DEFAULT 1,
    sort_order INTEGER NOT NULL DEFAULT 0,
    updated_at TEXT NOT NULL
);

CREATE TABLE IF NOT EXISTS addon_catalog (
    code TEXT PRIMARY KEY,
    name_vi TEXT NOT NULL,
    name_en TEXT NOT NULL,
    resource_type TEXT NOT NULL CHECK (resource_type IN ('STORAGE_MB', 'ROWS_READ', 'ROWS_WRITTEN', 'EXTRA_DB')),
    quantity INTEGER NOT NULL CHECK (quantity > 0),
    price_vnd INTEGER NOT NULL CHECK (price_vnd >= 0),
    duration_days INTEGER NOT NULL DEFAULT 30,
    is_active INTEGER NOT NULL DEFAULT 1,
    sort_order INTEGER NOT NULL DEFAULT 0,
    updated_at TEXT NOT NULL
);

CREATE TABLE IF NOT EXISTS wallets (
    user_id TEXT PRIMARY KEY,
    balance_vnd INTEGER NOT NULL DEFAULT 0 CHECK (balance_vnd >= 0),
    total_deposited_vnd INTEGER NOT NULL DEFAULT 0,
    total_spent_vnd INTEGER NOT NULL DEFAULT 0,
    updated_at TEXT NOT NULL
);

CREATE TABLE IF NOT EXISTS subscriptions (
    id TEXT PRIMARY KEY,
    user_id TEXT NOT NULL,
    plan_code TEXT NOT NULL,
    -- Entitlement snapshots protect paid customers when admins change plan pricing/limits later
    snapshot_price_vnd INTEGER NOT NULL,
    snapshot_storage_mb INTEGER NOT NULL,
    snapshot_rows_read_limit INTEGER NOT NULL,
    snapshot_rows_written_limit INTEGER NOT NULL,
    snapshot_max_databases INTEGER NOT NULL,
    snapshot_max_tokens INTEGER NOT NULL,
    snapshot_rate_limit_rps INTEGER NOT NULL,
    snapshot_duration_days INTEGER NOT NULL,
    extra_storage_mb INTEGER NOT NULL DEFAULT 0,
    extra_rows_read INTEGER NOT NULL DEFAULT 0,
    extra_rows_written INTEGER NOT NULL DEFAULT 0,
    extra_databases INTEGER NOT NULL DEFAULT 0,
    status TEXT NOT NULL DEFAULT 'ACTIVE' CHECK (status IN ('ACTIVE', 'EXPIRED', 'GRACE_BACKUP', 'CANCELLED')),
    starts_at TEXT NOT NULL,
    expires_at TEXT NOT NULL,
    warn_3d_sent INTEGER NOT NULL DEFAULT 0,
    warn_1d_sent INTEGER NOT NULL DEFAULT 0,
    expired_notified INTEGER NOT NULL DEFAULT 0,
    created_at TEXT NOT NULL,
    updated_at TEXT NOT NULL
);

CREATE INDEX IF NOT EXISTS idx_subscriptions_user_status ON subscriptions(user_id, status);
CREATE INDEX IF NOT EXISTS idx_subscriptions_expires ON subscriptions(status, expires_at);

CREATE TABLE IF NOT EXISTS subscription_addons (
    id TEXT PRIMARY KEY,
    subscription_id TEXT NOT NULL,
    user_id TEXT NOT NULL,
    addon_code TEXT NOT NULL,
    resource_type TEXT NOT NULL,
    quantity INTEGER NOT NULL,
    price_vnd INTEGER NOT NULL,
    starts_at TEXT NOT NULL,
    expires_at TEXT NOT NULL,
    status TEXT NOT NULL DEFAULT 'ACTIVE' CHECK (status IN ('ACTIVE', 'EXPIRED')),
    created_at TEXT NOT NULL,
    FOREIGN KEY (subscription_id) REFERENCES subscriptions(id) ON DELETE CASCADE
);

CREATE INDEX IF NOT EXISTS idx_sub_addons_sub ON subscription_addons(subscription_id, status);

CREATE TABLE IF NOT EXISTS coupons (
    code TEXT PRIMARY KEY COLLATE NOCASE,
    discount_type TEXT NOT NULL CHECK (discount_type IN ('PERCENT', 'FIXED_VND')),
    discount_value INTEGER NOT NULL CHECK (discount_value > 0),
    min_order_vnd INTEGER NOT NULL DEFAULT 0,
    max_discount_vnd INTEGER NOT NULL DEFAULT 0,
    max_uses INTEGER NOT NULL DEFAULT 0,
    used_count INTEGER NOT NULL DEFAULT 0,
    valid_from TEXT NOT NULL,
    valid_until TEXT NOT NULL,
    is_active INTEGER NOT NULL DEFAULT 1,
    created_by TEXT,
    created_at TEXT NOT NULL
);

CREATE TABLE IF NOT EXISTS orders (
    id TEXT PRIMARY KEY,
    user_id TEXT NOT NULL,
    order_type TEXT NOT NULL CHECK (order_type IN ('TOPUP', 'PLAN_PURCHASE', 'PLAN_RENEW', 'PLAN_UPGRADE', 'ADDON')),
    reference_code TEXT NOT NULL UNIQUE,
    plan_code TEXT,
    addon_code TEXT,
    coupon_code TEXT,
    subtotal_vnd INTEGER NOT NULL,
    discount_vnd INTEGER NOT NULL DEFAULT 0,
    amount_vnd INTEGER NOT NULL,
    status TEXT NOT NULL DEFAULT 'PENDING' CHECK (status IN ('PENDING', 'PAID', 'EXPIRED', 'CANCELLED', 'FAILED')),
    vietqr_url TEXT,
    metadata_json TEXT,
    paid_at TEXT,
    expires_at TEXT NOT NULL,
    created_at TEXT NOT NULL
);

CREATE INDEX IF NOT EXISTS idx_orders_user ON orders(user_id, created_at);
CREATE INDEX IF NOT EXISTS idx_orders_status ON orders(status, expires_at);

CREATE TABLE IF NOT EXISTS transactions (
    id TEXT PRIMARY KEY,
    idempotency_key TEXT NOT NULL UNIQUE,
    external_tx_id TEXT UNIQUE,
    user_id TEXT NOT NULL,
    order_id TEXT,
    tx_type TEXT NOT NULL CHECK (tx_type IN ('DEPOSIT', 'PURCHASE', 'RENEWAL', 'UPGRADE', 'ADDON', 'ADMIN_ADJUST', 'REFUND')),
    amount_vnd INTEGER NOT NULL,
    balance_before_vnd INTEGER NOT NULL,
    balance_after_vnd INTEGER NOT NULL,
    description TEXT NOT NULL,
    admin_reason TEXT,
    actor_id TEXT,
    created_at TEXT NOT NULL
);

CREATE INDEX IF NOT EXISTS idx_transactions_user ON transactions(user_id, created_at);
CREATE INDEX IF NOT EXISTS idx_transactions_type_date ON transactions(tx_type, created_at);

CREATE TABLE IF NOT EXISTS renewal_history (
    id TEXT PRIMARY KEY,
    subscription_id TEXT NOT NULL,
    user_id TEXT NOT NULL,
    order_id TEXT,
    plan_code TEXT NOT NULL,
    previous_expires_at TEXT NOT NULL,
    new_expires_at TEXT NOT NULL,
    amount_vnd INTEGER NOT NULL,
    created_at TEXT NOT NULL
);

CREATE INDEX IF NOT EXISTS idx_renewal_user ON renewal_history(user_id, created_at);
