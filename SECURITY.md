# SECURITY.md — Kiến Trúc Bảo Mật DATARIN V1.1 (NO-R2)

Bảo mật là ưu tiên cao nhất của DATARIN. Dưới đây là 10 lớp phòng thủ được triển khai thực tế trong mã nguồn:

## 1. Bảo vệ bí mật hệ thống
- Toàn bộ bí mật khởi tạo (`SESSION_SECRET`, `MASTER_ENCRYPTION_KEY`, `TOKEN_HASH_SECRET`, `TURSO_*`, `TELEGRAM_BOT_TOKEN`, `BANK_API_TOKEN`, `TURNSTILE_SECRET_KEY`, `ORIGIN_AUTH_SECRET`, `SCHEDULER_SECRET`) chỉ đọc từ biến môi trường backend. Phiên bản V1.1 đã loại bỏ hoàn toàn các biến R2/S3 (`BACKUP_STORAGE_*`).
- Chỉ biến công khai (`TURNSTILE_SITE_KEY`, `PUBLIC_BASE_URL`, `DATABASE_API_BASE_URL`, `TELEGRAM_BOT_USERNAME`) được đưa ra template frontend.
- Bí mật được Admin thêm sau khi deploy (token nguồn Turso, tọa độ DB khách hàng, TOTP secret, DEK backup) đều mã hóa bằng **AES-256-GCM** với nonce 96-bit CSPRNG ngẫu nhiên cho từng lần mã hóa, gắn AAD theo từng đối tượng và hỗ trợ **luân chuyển khóa** (`MASTER_ENCRYPTION_KEY` + `MASTER_ENCRYPTION_KEY_PREVIOUS` + endpoint `/api/v1/admin/keys/rotate-check`).
- `SecretScrubber` tự động ẩn token `db_live_*`, JWT, Bearer, bot token và chuỗi mã hóa khỏi mọi log ứng dụng và bảng `security_logs` / `audit_logs`.

## 2. Bảo mật đăng nhập & phiên
- Mật khẩu băm bằng **Argon2id** (`argon2-cffi`, salt ngẫu nhiên 16 byte, 32 MiB memory cost phù hợp Render Free).
- Chống brute-force theo cả IP và tài khoản (sliding window + bảng `login_attempts` bền vững sau restart).
- Bắt buộc **Cloudflare Turnstile** kiểm chứng tại backend.
- Thông báo lỗi đăng nhập đồng nhất (`Thông tin đăng nhập không chính xác`) chống dò tìm tài khoản (user enumeration).
- Hỗ trợ **2FA TOTP (RFC 6238)** kèm mã khôi phục 1 lần (hash HMAC-SHA256) cho cả Admin và khách hàng.
- Cookie phiên: `HttpOnly`, `Secure` (production), `SameSite=Lax`, token lưu dạng HMAC-SHA256.
- Chống **CSRF** bắt buộc header `X-CSRF-Token` so sánh constant-time trên mọi request thay đổi trạng thái.
- Hỗ trợ xoay phiên (`rotate-session`), quản lý thiết bị, thu hồi phiên và cảnh báo đăng nhập bất thường qua Telegram + Security Log.

## 3. Phân quyền RBAC & chống IDOR/BOLA
- 4 vai trò: `OWNER`, `ADMIN`, `SUPPORT`, `USER`.
- Kiểm tra quyền trên từng endpoint backend; không tin dữ liệu role từ frontend.
- Mọi thao tác đọc/ghi/xóa/clone/backup/restore database đều xác minh `db.user_id == current_user.id` tại backend.
- Vai trò `SUPPORT` bị chặn truy cập dữ liệu khách hàng, bảng `audit_logs` và thông số bí mật nguồn Turso.
- Thao tác quản trị nhạy cảm yêu cầu **xác thực lại** (`/api/v1/auth/reauth` hiệu lực 15 phút) và ghi `audit_logs`.

## 4. Bảo mật SQL đa lớp
- Database quản trị (3 DB) và database khách hàng tách biệt hoàn toàn.
- Truy vấn quản trị dùng 100% parameterized queries.
- `app/services/sql_guard.py` phân tích từ vựng SQL (không dùng regex đơn thuần): chặn `ATTACH`, `DETACH`, `load_extension`, `VACUUM INTO`, `PRAGMA` ngoài danh sách chỉ đọc an toàn, truy vấn stacked `;`, và bắt buộc `LIMIT` cho `WITH RECURSIVE`.
- Phòng thủ theo chiều sâu ở tầng engine: cấp cặp token `full-access` và `read-only` riêng cho từng DB khách hàng (hoặc `mode=ro` + `PRAGMA query_only=ON` khi chạy SQLite cục bộ), kết hợp timeout và giới hạn số dòng/kích thước kết quả.

## 5. Bảo mật HTTP & Cloudflare Origin
- Header cứng hóa qua `SecurityMiddleware`: `Content-Security-Policy` (không `'unsafe-inline'` cho script), `X-Content-Type-Options: nosniff`, `X-Frame-Options: DENY`, `frame-ancestors 'none'`, `Referrer-Policy`, `Permissions-Policy`, `Strict-Transport-Security` (HTTPS production), `Cache-Control: no-store` cho mọi tuyến nhạy cảm.
- CORS whitelist nghiêm ngặt, cấm wildcard khi bật credentials.
- Chặn truyền token qua query string (`?token=...`).
- Kiểm tra kích thước body, `Content-Type`, chặn đồng thời `Transfer-Encoding` + `Content-Length` (chống request smuggling cơ bản), chống Open Redirect và SSRF (whitelist endpoint Turso HTTPS).
- **Bảo vệ Render Origin**: Xác thực header `X-Datarin-Origin-Secret` do Cloudflare Transform Rule chèn vào; không tin `CF-Connecting-IP`/`X-Forwarded-For` nếu chưa xác minh origin. Lưu ý: nếu triển khai Render Free không có Cloudflare Rule gửi header này, cần để trống `ORIGIN_AUTH_SECRET` và toàn bộ lớp auth/rate-limit/Turnstile tại backend vẫn hoạt động đầy đủ.

## 6. Không rò rỉ thông tin lỗi & mã nguồn
- Production ép `DEBUG=false`, tắt `/docs`, `/redoc`, `/openapi.json`.
- Mọi lỗi chỉ trả về `{ok: false, error: {code, message, request_id}}`, không lộ stack trace, đường dẫn máy chủ hay thông điệp lỗi gốc của Turso.
- Thư mục `app/static/` chỉ chứa CSS/JS/SVG công khai, tách biệt hoàn toàn với mã nguồn backend và `.env`.

## 7. An toàn Backup & Restore (Telegram Chunked <= 15 MB + Signed Manifest — Không R2/S3)
- Backup nén Gzip trực tiếp theo luồng (`zlib` streaming, không tạo tệp `.gz` trung gian) + mã hóa **AES-256-GCM** phân khung 1 MiB + tự động cắt thành các phần mã hóa tối đa **15 MB** (`<= 15,728,640 bytes`, dưới ngưỡng 20 MB `getFile` và 50 MB `sendDocument` của Telegram Bot API) + checksum SHA-256 cho từng phần và toàn bộ bản sao lưu.
- Metadata từng phần (`backup_id`, `part_index`, `telegram_file_id`, `telegram_message_id`, `chunk_sha256`) lưu bền vững trên Turso 03 (`backup_chunks`), kèm tệp **Manifest JSON có chữ ký HMAC-SHA256** gửi cho khách hàng. Không lưu bản backup lâu dài trên ổ đĩa tạm của Render; mọi tệp tạm đều bị xóa sạch ngay sau khi gửi/ghép.
- Hệ thống bắt buộc tải ngược Manifest và toàn bộ các phần từ Telegram về để xác minh giải mã & `PRAGMA integrity_check` (`download_verified = 1`, `restore_verified = 1`) trước khi coi bản sao lưu là hợp lệ; đồng thời giữ DB gốc tối thiểu **72 giờ** trước khi thu hồi.
- Restore qua `/up CODE_GOI` (reply vào tệp Manifest trên Telegram) xác minh Telegram ID, quyền sở hữu backup, mã `/up` dùng 1 lần, chữ ký HMAC Manifest, đối chiếu danh sách `backup_chunks` trên Turso 03, tự động tải & ghép đủ `1..N` phần, xác minh SHA-256 từng phần & tổng, chống zip bomb (giới hạn dung lượng giải nén & tỷ lệ nén streaming), chống path traversal, xác minh magic header `SQLite format 3\0`, phục hồi vào DB tạm để chạy `PRAGMA integrity_check` trước khi kích hoạt.
- **Lưu ý minh bạch:** Telegram là kênh vận chuyển và lưu giữ bản sao lưu mã hóa, **không phải** kho lưu trữ sao lưu có cam kết độ bền (durability SLA) độc lập. Khách hàng được cung cấp API tải trực tiếp tệp sao lưu mã hóa (`.drnbk`) và tệp Manifest (`.manifest.json`) về thiết bị để lưu giữ độc lập.

## 8. Giới hạn kiểm thử độc lập
Dự án đã có bộ kiểm thử tự động kiểm tra đầy đủ 18 kịch bản bảo mật trong `tests/` và báo cáo chi tiết tại `docs/SECURITY_TEST_REPORT.md`. Trước khi vận hành thương mại quy mô lớn, khuyến nghị thực hiện thêm đánh giá xâm nhập độc lập (external penetration test) trên môi trường staging thật.
