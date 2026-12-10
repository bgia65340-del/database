# Báo Cáo Kiểm Thử Bảo Mật — DATARIN Database Cloud Platform V1.0

- **Ngày thực hiện:** 10/12/2026 (UTC+7)
- **Bộ kiểm thử tự động:** `pytest 9.2.0` (`19 passed, 0 failed` trong 89.94s)
- **Quét tĩnh mã nguồn & bí mật:** `python scripts/security_scan.py` (0 phát hiện rò rỉ bí mật, 0 `.env`, 0 file `.py` trong `static/`, 15/15 dependency đã ràng buộc phiên bản)
- **Kiểm tra nhất quán dependency:** `python -m pip check` (`No broken requirements found.`)

> **Tuyên bố trung thực:** Kết quả dưới đây phản ánh kiểm thử tự động nội bộ và phân tích tĩnh trên toàn bộ mã nguồn. Nền tảng **không tuyên bố bảo mật tuyệt đối**; khuyến nghị thực hiện kiểm thử xâm nhập độc lập (external penetration testing) trên môi trường staging kết nối Turso/Cloudflare thật trước khi vận hành thương mại quy mô lớn.

## 1. Lỗ Hổng Thực Tế Được Phát Hiện & Khắc Phục Trong Quá Trình Kiểm Thử

| ID | Phát hiện thực tế khi kiểm thử | Mức độ | Khắc phục đã áp dụng & tái kiểm |
|---|---|---|---|
| SEC-001 | **TOCTOU Quota Race Condition** (`test_quota_concurrency_race_condition`): 12 truy vấn `INSERT` đồng thời cùng đi qua bước `preflight_check` trước khi ghi nhận mức tiêu thụ, khiến tổng số ghi vượt ngưỡng 5 dòng ghi của bài test. | **HIGH** | Triển khai cơ chế giữ chỗ & đối soát nguyên tử (`QuotaEngine.preflight_reserve` + `record_usage` / `release_reservation` trong khối `try/finally` dưới khóa theo từng user). Tái kiểm `test_quota_concurrency_race_condition`: **PASSED** (chặn đứng vượt hạn mức). |
| SEC-002 | **Inline Script vi phạm CSP chặt** ở trang `/status`: bản nháp ban đầu chứa `<script>` inline sẽ bị chặn bởi `script-src 'self'`. | **MEDIUM** | Tách sang tệp ngoài `/static/js/status.js`. Toàn bộ trang HTML tuân thủ `script-src 'self' https://challenges.cloudflare.com` không có `'unsafe-inline'`. |

## 2. Kết Quả Kiểm Thử 18 Hạng Mục Bảo Mật (Mục XVI.10)

| # | Hạng mục bảo mật | Bài kiểm thử thực tế | Kết quả |
|---|---|---|---|
| 1 | **SQL Injection** (Mgmt DB & Customer SQL Guard) | `test_gateway_sql_guard_tokens_and_cross_tenant_isolation`, parameterized queries trên 3 DB quản trị; chặn `ATTACH`, `/* comment */ ATTACH`, `load_extension`, `PRAGMA writable_schema`, `PRAGMA database_list`, `VACUUM INTO`, stacked `;`, `WITH RECURSIVE` không có `LIMIT`. | **PASSED** |
| 2 | **XSS & CSP** | `test_security_headers_open_redirect_and_zero_secret_leak` (escapeHtml toàn bộ DOM động + CSP không có `'unsafe-inline'` ở `script-src` + `X-Content-Type-Options: nosniff`). | **PASSED** |
| 3 | **CSRF** | `test_register_login_turnstile_csrf_and_no_enumeration` (từ chối mọi request thay đổi trạng thái thiếu/sai `X-CSRF-Token` bằng `403 CSRF_FAILED`). | **PASSED** |
| 4 | **IDOR** | `test_gateway_sql_guard_tokens_and_cross_tenant_isolation`, `test_expiry_backup_72h_retention_and_telegram_up_restore` (xác minh `user_id` ở mọi thao tác DB/Token/Backup/Restore). | **PASSED** |
| 5 | **BOLA** | `test_rbac_privilege_escalation_and_reauth` & kiểm tra quyền sở hữu tài nguyên backend trên từng endpoint. | **PASSED** |
| 6 | **SSRF** | `test_turso_sources_runtime_add_encryption_ssrf_and_maintenance` (chặn `http://169.254.169.254/latest/meta-data`, chỉ cho phép HTTPS tới `api.turso.tech` / `*.turso.io`, tắt `follow_redirects`). | **PASSED** |
| 7 | **Token & Secret Leakage** | `test_security_headers_open_redirect_and_zero_secret_leak`, `test_turso_sources_runtime_add_encryption_ssrf_and_maintenance`, `test_gateway_sql_guard_tokens_and_cross_tenant_isolation` (cấm `?token=` ở query string, ẩn token Turso sau AES-256-GCM, 0 secret trong HTML/static/logs). | **PASSED** |
| 8 | **Privilege Escalation** | `test_rbac_privilege_escalation_and_reauth` (`USER` bị chặn khỏi `/admin`; `SUPPORT` bị chặn chỉnh số dư/xem audit log/thêm nguồn Turso; `OWNER`/`ADMIN` phải re-auth trước thao tác nhạy cảm). | **PASSED** |
| 9 | **Session Hijacking / Rotation** | `test_register_login_turnstile_csrf_and_no_enumeration` (cookie `HttpOnly`, `SameSite=Lax`, xoay phiên vô hiệu hóa ngay cookie cũ). | **PASSED** |
| 10 | **Rate Limit Bypass** | `test_gateway_sql_guard_tokens_and_cross_tenant_isolation` (xác minh gói FREE 2 req/giây chặn request thứ 3 bằng `429 RATE_LIMITED`), `test_auth_and_free.py`. | **PASSED** |
| 11 | **Quota Race Condition** | `test_quota_concurrency_race_condition` (12 truy vấn ghi đồng thời với hạn mức 5 dòng ghi; kiểm chứng giữ chỗ nguyên tử). | **PASSED** |
| 12 | **Payment Replay** | `test_vietqr_topup_replay_protection_and_integer_balance` (gửi lặp lại cùng `external_tx_id` trả `409 PAYMENT_DUPLICATE`, số dư nguyên vẹn, chặn webhook thiếu token ngân hàng). | **PASSED** |
| 13 | **Backup Tampering** | `test_backup_security_tampering_zip_bomb_path_traversal_and_large_chunking` (đổi 1 byte file `.drnbk` bị chặn ở cả SHA-256 và AES-256-GCM tag). | **PASSED** |
| 14 | **Zip Bomb** | `test_backup_security_tampering_zip_bomb_path_traversal_and_large_chunking` (file nén 10 MB zero thành <25 KB tỷ lệ >400x bị ngắt giữa luồng giải nén với mã `UNSAFE_ARCHIVE`). | **PASSED** |
| 15 | **Path Traversal** | `test_backup_security_tampering_zip_bomb_path_traversal_and_large_chunking` (chặn `../etc/passwd`, `a/../../secret`, `/abs/path`, `foo\bar`). | **PASSED** |
| 16 | **Cross-Tenant Access** | `test_gateway_sql_guard_tokens_and_cross_tenant_isolation`, `test_expiry_backup_72h_retention_and_telegram_up_restore` (chặn chéo API token & chặn chéo `/up` backup Telegram). | **PASSED** |
| 17 | **Origin Bypass** | `test_production_origin_bypass_and_disabled_swagger` (chế độ production có `ORIGIN_AUTH_SECRET` trả `403 ACCESS_DENIED` nếu gọi trực tiếp thiếu header Cloudflare, đồng thời tắt `/openapi.json`, bật HSTS). | **PASSED** |
| 18 | **Dependency & Secret Scanning** | `scripts/security_scan.py` + `pip check` + `test_static_repo_secret_and_hygiene_scan`. | **PASSED** |
