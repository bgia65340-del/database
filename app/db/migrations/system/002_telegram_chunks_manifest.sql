-- Turso 03 Migration 002: Telegram-Native Chunked Backup & Manifest Metadata (No R2/S3)

ALTER TABLE backups ADD COLUMN manifest_message_id TEXT;
ALTER TABLE backups ADD COLUMN manifest_file_id TEXT;
ALTER TABLE backups ADD COLUMN manifest_sha256 TEXT;
ALTER TABLE backups ADD COLUMN total_parts INTEGER NOT NULL DEFAULT 0;
ALTER TABLE backups ADD COLUMN download_verified INTEGER NOT NULL DEFAULT 0;

CREATE INDEX IF NOT EXISTS idx_backups_manifest_msg ON backups(telegram_chat_id, manifest_message_id);
CREATE INDEX IF NOT EXISTS idx_backups_manifest_file ON backups(manifest_file_id);

CREATE TABLE IF NOT EXISTS backup_chunks (
    id TEXT PRIMARY KEY,
    backup_id TEXT NOT NULL,
    part_index INTEGER NOT NULL CHECK (part_index >= 1),
    total_parts INTEGER NOT NULL CHECK (total_parts >= 1),
    chunk_size_bytes INTEGER NOT NULL CHECK (chunk_size_bytes > 0 AND chunk_size_bytes <= 15728640),
    chunk_sha256 TEXT NOT NULL,
    telegram_chat_id TEXT NOT NULL,
    telegram_message_id TEXT,
    telegram_file_id TEXT NOT NULL,
    uploaded_at TEXT NOT NULL,
    UNIQUE(backup_id, part_index),
    FOREIGN KEY (backup_id) REFERENCES backups(id) ON DELETE CASCADE
);

CREATE INDEX IF NOT EXISTS idx_backup_chunks_lookup ON backup_chunks(backup_id, part_index);
CREATE INDEX IF NOT EXISTS idx_backup_chunks_tg_msg ON backup_chunks(telegram_chat_id, telegram_message_id);
