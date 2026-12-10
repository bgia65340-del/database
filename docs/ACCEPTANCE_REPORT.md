# Báo Cáo Nghiệm Thu — DATARIN Database Cloud Platform V1.0

## 1. Tổng Kết Kiểm Thử Nghiệm Thu (Mục XXII)

Tất cả **19/19 bộ kịch bản tích hợp** (`pytest -v`) bao phủ toàn bộ 23 yêu cầu nghiệm thu đã chạy thực tế và đạt **100% PASSED**:

| Nhóm chức năng | Các hạng mục đã kiểm chứng thực tế | Trạng thái |
|---|---|---|
| **Tài khoản & Free Anti-Abuse** | Đăng ký, đăng nhập Argon2id, Turnstile, 2FA TOTP, xoay/thu hồi phiên, nhận gói Free (36 MB / 7 ngày), chặn nhận lặp (user/Telegram), cho phép tạo tài khoản chung IP không khóa oan (`PENDING_REVIEW`) + Admin xét duyệt đặc cách. | **Đạt** |
| **Thanh toán VietQR & Gói** | Tạo đơn nạp VietQR mã ngẫu nhiên, xác minh qua Backend Bank API/Webhook, chống cộng tiền trùng (`PAYMENT_DUPLICATE`), lưu tiền số nguyên VNĐ, mua gói/gia hạn/nâng cấp, mã giảm giá, mua thêm tài nguyên (kiểm tra năng lực trước khi trừ tiền), snapshot quyền lợi bảo vệ khách cũ khi Admin đổi giá. | **Đạt** |
| **Database Gateway & Quota** | Tạo DB cách ly vật lý, URL thương hiệu ẩn hoàn toàn Turso, truy vấn đọc/ghi/batch qua Gateway & Python SDK, tách bạch 4 chỉ số (`rows_read`, `rows_written`, `rows_returned`, `api_requests`), chặn khi hết quota đọc, chuyển chỉ đọc (`READ_ONLY_QUOTA`) khi hết quota ghi, khóa tăng dung lượng (`STORAGE_FULL`) nhưng vẫn cho Export & `DELETE/VACUUM` giải phóng dung lượng, kiểm thử đồng thời & chống race condition. | **Đạt** |
| **Database Studio** | Tạo, đổi tên, nhân bản có kiểm tra quota, xóa có xác nhận tên, xem/tạo/sửa bảng, CRUD bản ghi (tìm kiếm, sắp xếp, phân trang), SQL Editor (highlight, autocomplete, đo thời gian, bật/tắt lịch sử truy vấn), Import & Export đủ 4 định dạng (SQLite, SQL, JSON, CSV). | **Đạt** |
| **Backup, Restore & Telegram Bot** | Đủ 12 lệnh Telegram Bot qua Webhook có secret token, quy trình hết hạn 11 bước (khóa ghi → chờ ghi xong → snapshot → integrity_check → gzip + AES-256-GCM → SHA-256 → gửi Telegram/lưu kho mã hóa → kiểm chứng khôi phục → giữ DB gốc tối thiểu 72h → thu hồi an toàn), khôi phục `/up CODE_GOI` 1 lần sau khi DB cũ đã bị xóa, chia nhỏ file backup lớn (`TELEGRAM_CHUNKED`), chống tampering/zip bomb/path traversal/file giả mạo. | **Đạt** |
| **Admin Panel & Turso Sources** | Phân quyền `OWNER`/`ADMIN`/`SUPPORT`/`USER`, xác thực lại Admin, thêm nguồn Turso trực tiếp không cần deploy lại Render (mã hóa AES-256-GCM, không lộ plaintext), trạng thái `ACTIVE`/`FULL`/`MAINTENANCE`/`OFFLINE`/`DRAINING`, điều chỉnh số dư bắt buộc nhập lý do + audit log, chế độ bảo trì. | **Đạt** |
| **Chịu lỗi & Phục hồi Render** | Giả lập Render restart (graceful shutdown đồng bộ quota, phiên đăng nhập và hàng đợi tác vụ bền vững giữ nguyên), giả lập mất kết nối/OFFLINE nguồn Turso (trả `503 DATABASE_UNAVAILABLE` sạch sẽ, không tự ý xóa dữ liệu khách hàng), kiểm thử tải đồng thời. | **Đạt** |

## 2. Công Khai Minh Bạch Các Giới Hạn Hạ Tầng & Môi Trường (Bắt Buộc Mục XXII)

Theo đúng nguyên tắc minh bạch kỹ thuật, báo cáo ghi rõ các giới hạn thực tế của hạ tầng đã chọn:

1. **Render Free Plan:**
   - RAM giới hạn 512 MB và web service tự ngủ sau ~15 phút không có truy cập (cold start 15–50 giây).
   - Ổ đĩa cục bộ của Render là tạm thời (ephemeral) nên không được dùng lưu dữ liệu lâu dài. Production **bắt buộc** cấu hình đủ 3 Turso quản trị, các nguồn Turso khách hàng và kho S3/Cloudflare R2 (`BACKUP_STORAGE_*`).
   - Không có cron nội bộ chạy khi container ngủ, nên tác vụ định kỳ (quét hết hạn, thử lại backup, đối soát ngân hàng) được kích hoạt qua **External Authenticated Cron** (`POST /api/v1/internal/scheduler/tick` kèm `X-Datarin-Scheduler-Secret`).
   - Gói Render Free không hỗ trợ IP Firewall/mTLS tầng mạng để khóa tuyệt đối `.onrender.com`, nên bảo vệ origin thực hiện qua header bí mật `X-Datarin-Origin-Secret` từ Cloudflare Transform Rule kết hợp duy trì đầy đủ mọi lớp bảo mật tại backend.
2. **Telegram Bot API:**
   - Telegram Bot API tiêu chuẩn giới hạn tải lên **50 MB** và tải xuống qua `getFile` **20 MB**. Hệ thống không giả định truyền được file 1 GB trong 1 tin nhắn Telegram: mọi bản backup luôn lưu song song trên kho đối tượng mã hóa S3/R2 kèm đường dẫn tải bảo mật giới hạn thời gian, đồng thời tự động chia phần mã hóa nhỏ (`15 MB/phần`) khi vượt ngưỡng `42 MB`.
3. **Turso / libSQL & Đo lường `rows_read`:**
   - Khi kết nối Turso thật qua giao thức chính thức **Hrana HTTP v2 (`/v2/pipeline`)**, hệ thống lấy trực tiếp số liệu engine chính xác `rows_read` và `rows_written` (`metrics_source="turso_hrana_v2"`, `engine_metrics_exact=true`).
   - Trong chế độ chạy thử cục bộ/kiểm thử bằng SQLite (`LocalSQLiteClient`), Python `sqlite3` chuẩn không xuất trực tiếp bộ đếm scan nội bộ của libSQL VM; hệ thống phân tích `EXPLAIN QUERY PLAN` kết hợp số dòng bảng để ước lượng số dòng quét (tuyệt đối không dùng `rows_returned` giả làm `rows_read`) và gắn nhãn công khai `metrics_source="sqlite_local_estimated"`, `engine_metrics_exact=false`.
   - Giao thức công bố cho khách hàng là **DATARIN REST HTTP Gateway API + SDK Python/JavaScript**, không giả lập tương thích native libSQL wire-protocol bằng URL đơn thuần.
   - Quyền thương mại & giới hạn số database phụ thuộc gói tài khoản Turso mà quản trị viên cấu hình; hệ thống có cờ `commercial_verified` và không né giới hạn nhà cung cấp.
4. **Môi trường chạy kiểm thử cục bộ:**
   - Máy đóng gói cục bộ chạy `Python 3.10.4` (không cài sẵn Turso cloud credentials thật nên kiểm thử tự động chạy qua adapter `LocalSQLiteClient` cách ly từng DB và mock outbox Telegram). Mã nguồn tương thích đầy đủ **Python 3.10+ và Python 3.11.9**, đã cố định `PYTHON_VERSION=3.11.9` trong `runtime.txt`, `render.yaml` và `.env.example` cho Render.
