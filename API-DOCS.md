# API-DOCS.md — Tài Liệu DATARIN Database Gateway & Platform API

## 1. Customer Database Gateway API

Mọi ứng dụng bên ngoài (Website, Bot Telegram, Mobile Backend) kết nối thông qua URL & Token mang thương hiệu nền tảng:

- **Base URL:** `https://db.your-domain.com/v1/database/{DB_ID}`
- **Header bắt buộc:** `Authorization: Bearer db_live_YOUR_TOKEN_HERE`
- **Cấm:** Không truyền token qua query string (`?token=...` trả về `400 TOKEN_IN_QUERY_FORBIDDEN`).

> **Minh bạch giao thức:** Đây là REST HTTP Gateway API chính thức của DATARIN kèm SDK Python & JavaScript. Nền tảng không giả mạo tương thích giao thức libSQL native wire-protocol bằng URL đơn thuần.

### `POST /v1/database/{DB_ID}/execute`
Thực thi một câu lệnh SQL đã tham số hóa.

Request:
```json
{
  "sql": "SELECT id, email FROM customers WHERE tier = ? LIMIT 20",
  "params": ["vip"]
}
```

Response (`200 OK`):
```json
{
  "ok": true,
  "database_id": "db_a1b2c3d4",
  "request_id": "req_9f8e7d6c5b4a",
  "results": [
    {
      "columns": ["id", "email"],
      "rows": [[1, "alice@example.com"]],
      "rows_returned": 1,
      "rows_read": 1,
      "rows_written": 0,
      "affected_row_count": 0,
      "last_insert_rowid": null,
      "duration_ms": 1.24,
      "statement_kind": "READ"
    }
  ],
  "metrics": {
    "rows_read": 1,
    "rows_written": 0,
    "rows_returned": 1,
    "api_requests": 1,
    "duration_ms": 1.24,
    "bytes_transferred": 268,
    "metrics_source": "turso_hrana_v2",
    "engine_metrics_exact": true,
    "rate_limit_remaining": 4
  }
}
```

### `POST /v1/database/{DB_ID}/batch`
Thực thi tối đa 25 câu lệnh (hỗ trợ `transactional: true` nguyên tử).

```json
{
  "transactional": true,
  "statements": [
    {"sql": "INSERT INTO items(name) VALUES (?)", "params": ["Item A"]},
    {"sql": "INSERT INTO items(name) VALUES (?)", "params": ["Item B"]}
  ]
}
```

### `GET /v1/database/{DB_ID}/health`
Kiểm tra nhanh trạng thái sẵn sàng và độ trễ của database.

## 2. Platform Management APIs (Session Cookie + `X-CSRF-Token`)

- **Auth:** `POST /api/v1/auth/register`, `POST /api/v1/auth/login`, `POST /api/v1/auth/logout`, `GET /api/v1/auth/me`, `POST /api/v1/auth/reauth`, `POST /api/v1/auth/rotate-session`, `GET/DELETE /api/v1/auth/sessions`, `POST /api/v1/auth/2fa/setup|enable|disable`, `POST /api/v1/auth/change-password`.
- **Dashboard:** `GET /api/v1/dashboard/overview`, `POST /api/v1/dashboard/restore-code`.
- **Databases:** `GET/POST /api/v1/databases`, `GET /api/v1/databases/{id}`, `PATCH /{id}/rename`, `POST /{id}/delete`, `POST /{id}/clone`, `GET/POST /{id}/tables`, `POST /{id}/tables/{tbl}/alter`, `GET/POST/PATCH/DELETE /{id}/tables/{tbl}/rows`, `POST /{id}/sql`, `GET /{id}/export?fmt=sqlite|sql|json|csv`, `POST /{id}/import`, `GET/POST /{id}/backups`, `GET /{id}/backups/{backup_id}/download` (streaming tệp `.drnbk` mã hóa ghép trực tiếp từ các phần Telegram), `GET /{id}/backups/{backup_id}/manifest` (tải tệp `.manifest.json` đã ký HMAC), `POST /api/v1/databases/restore`.
- **Tokens:** `GET/POST /api/v1/tokens`, `DELETE /api/v1/tokens/{id}`.
- **Billing:** `GET /api/v1/billing/catalog`, `GET /api/v1/billing/history`, `POST /api/v1/billing/topup`, `POST /api/v1/billing/topup/check`, `POST /api/v1/billing/bank-webhook`, `POST /api/v1/billing/claim-free`, `POST /api/v1/billing/plans/purchase`, `POST /api/v1/billing/addons/purchase`.
- **Telegram:** `POST /api/v1/telegram/link-code`, `POST /api/v1/telegram/webhook`.
- **Scheduler & Status:** `GET /api/v1/health`, `GET /api/v1/status`, `POST /api/v1/internal/scheduler/tick`.
- **Admin:** `GET /api/v1/admin/overview`, `GET /api/v1/admin/collections`, `GET/PATCH /api/v1/admin/users`, `POST /api/v1/admin/users/{id}/adjust-balance`, `PATCH /api/v1/admin/plans/{code}`, `PATCH /api/v1/admin/addons/{code}`, `POST /api/v1/admin/coupons`, `GET/POST/PATCH /api/v1/admin/turso-sources`, `POST /api/v1/admin/config`, `POST /api/v1/admin/ip-rules`, `POST /api/v1/admin/announcements`, `POST /api/v1/admin/scheduler/run`.

## 3. Danh mục mã lỗi công khai

| Mã lỗi | HTTP | Mô tả |
|---|---|---|
| `INVALID_CREDENTIALS` | 401 | Sai thông tin đăng nhập hoặc chưa đăng nhập |
| `INVALID_TOKEN` / `TOKEN_REVOKED` / `TOKEN_EXPIRED` | 401 | API Token không hợp lệ, đã thu hồi hoặc hết hạn |
| `TOKEN_IN_QUERY_FORBIDDEN` | 400 | Cấm truyền token qua query string |
| `TOKEN_SCOPE_DENIED` / `ACCESS_DENIED` | 403 | Không đủ quyền RBAC, sai DB scope hoặc sai IP allowlist |
| `CSRF_FAILED` / `TURNSTILE_FAILED` / `REAUTH_REQUIRED` | 403/400 | Lỗi xác thực bảo mật |
| `RATE_LIMITED` / `CONCURRENCY_LIMITED` | 429 | Vượt giới hạn RPS hoặc truy vấn đồng thời |
| `READ_QUOTA_EXCEEDED` / `WRITE_QUOTA_EXCEEDED` / `STORAGE_QUOTA_EXCEEDED` | 429 | Vượt hạn mức tài nguyên chu kỳ |
| `DATABASE_READ_ONLY` / `DATABASE_LOCKED` / `DATABASE_UNAVAILABLE` | 403/423/503 | Trạng thái bảo vệ hoặc bảo trì DB |
| `SQL_BLOCKED` / `SQL_SYNTAX_ERROR` / `SQL_EXECUTION_ERROR` | 403/400 | Lỗi cú pháp hoặc SQL vi phạm chính sách bảo mật |
| `PAYMENT_DUPLICATE` / `PAYMENT_VERIFICATION_FAILED` / `INSUFFICIENT_BALANCE` | 409/400/402 | Lỗi thanh toán & ví |
| `RESTORE_CODE_INVALID` / `RESTORE_FAILED` / `UNSAFE_ARCHIVE` | 400/403 | Lỗi xác minh khôi phục hoặc tệp nguy hiểm |
