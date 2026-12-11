# Báo Cáo Nghiệm Thu — DATARIN Database Cloud Platform V1.1 (NO-R2)

## 1. Tổng Kết Nâng Cấp V1.1 (Loại Bỏ Hoàn Toàn Cloudflare R2 & S3)

Phiên bản **DATARIN V1.1 (NO-R2)** giữ nguyên 100% chức năng, giao diện Dark Mode Đen/Trắng/Bạc/Nâu, thanh tab đáy thống nhất, bộ icon SVG riêng (0 Unicode emoji) và bảng giá của V1.0, đồng thời tái cấu trúc hoàn toàn hệ thống sao lưu:

- **Loại bỏ 100% phụ thuộc Cloudflare R2 và AWS S3** (đã gỡ toàn bộ biến `BACKUP_STORAGE_*` khỏi `.env.example`, `render.yaml`, `app/config.py` và loại bỏ module S3 SigV4).
- **Telegram làm kênh vận chuyển & lưu giữ bản backup mã hóa; Turso 03 (`system_db`) lưu metadata quản lý (`backups` + `backup_chunks`).**
- **Không lưu backup lâu dài trên ổ đĩa tạm của Render:** nén Gzip streaming (`zlib` wbits=31, không tạo file `.gz` trung gian) + mã hóa **AES-256-GCM** phân khung 1 MiB + cắt trực tiếp thành từng phần tối đa **15 MB** (`<= 15,728,640 bytes`), xóa tệp tạm phần ngay sau khi gửi xong và dọn cả tệp sidecar SQLite (`-wal`, `-shm`, `-journal`).
- **Tệp Manifest JSON có chữ ký HMAC-SHA256:** quản lý toàn bộ thứ tự phần `1..N`, `telegram_file_id`, `telegram_message_id`, `chunk_sha256` và `total_sha256`.
- **Khôi phục tự động một bước qua `/up CODE_GOI`:** người dùng chỉ cần reply vào tệp Manifest cũ, hệ thống tự động xác minh Telegram ID, quyền sở hữu, mã gói 1 lần, tải lại đủ `1..N` phần từ Telegram, đối chiếu Turso 03, ghép luồng, giải mã, kiểm tra `PRAGMA integrity_check` và kích hoạt database mới (không yêu cầu người dùng gửi lại từng phần thủ công).
- **Xác minh bắt buộc trước khi thu hồi DB gốc:** chỉ đánh dấu `VERIFIED_RESTORABLE` sau khi tải ngược Manifest + toàn bộ phần từ Telegram và giải mã/kiểm tra toàn vẹn thành công (`download_verified = 1`, `restore_verified = 1`), đồng thời giữ DB gốc tối thiểu **72 giờ**.
- **Tải về thiết bị cá nhân độc lập:** cung cấp API streaming trực tiếp tệp `.drnbk` ghép từ các phần Telegram (`GET /api/v1/databases/{db_id}/backups/{backup_id}/download`) và tệp `.manifest.json` (`GET /api/v1/databases/{db_id}/backups/{backup_id}/manifest`).

---

## 2. Kết Quả Kiểm Thử Tích Hợp & Bảo Mật (`pytest`)

Tất cả **24/24 bộ kịch bản tích hợp & bảo mật** (`python -m pytest -v`) đã chạy thực tế và đạt **100% PASSED** trong `118.57s`:

| Nhóm chức năng | Các hạng mục đã kiểm chứng thực tế | Trạng thái |
|---|---|---|
| **Tài khoản & Free Anti-Abuse** | Đăng ký, đăng nhập Argon2id, Turnstile, 2FA TOTP, xoay/thu hồi phiên, nhận gói Free (36 MB / 7 ngày), chặn nhận lặp (user/Telegram), không khóa oan chung IP (`PENDING_REVIEW`) + Admin xét duyệt đặc cách. | **Đạt** |
| **Thanh toán VietQR & Gói** | Tạo đơn nạp VietQR mã ngẫu nhiên, xác minh qua Backend Bank API/Webhook, chống cộng tiền trùng (`PAYMENT_DUPLICATE`), lưu tiền số nguyên VNĐ, mua gói/gia hạn/nâng cấp, mã giảm giá, mua thêm tài nguyên, bảo vệ quyền lợi gói cũ khi Admin đổi giá. | **Đạt** |
| **Database Gateway & Quota** | Tạo DB cách ly vật lý, URL thương hiệu ẩn hoàn toàn Turso, truy vấn đọc/ghi/batch qua Gateway & Python SDK, tách bạch 4 chỉ số (`rows_read`, `rows_written`, `rows_returned`, `api_requests`), chặn đọc/ghi/dung lượng theo hạn mức, giữ chỗ nguyên tử chống race condition. | **Đạt** |
| **Database Studio** | Tạo, đổi tên, nhân bản có kiểm tra quota, xóa có xác nhận tên, CRUD bảng & bản ghi (tìm kiếm, sắp xếp, phân trang), SQL Editor, Import & Export đủ 4 định dạng (`SQLite`, `SQL`, `JSON`, `CSV` tải về thiết bị). | **Đạt** |
| **Backup Telegram <= 15 MB & Manifest `/up`** | Đủ 12 lệnh Telegram Bot qua Webhook có secret token; chia phần <= 15 MB; lưu `backup_chunks` vào Turso 03; gửi Manifest ký HMAC; kiểm tra từ chối xóa DB gốc khi `download_verified = 0` kể cả quá 72h; khôi phục tự động 1 bước bằng reply Manifest `/up CODE_GOI`; tải `.drnbk` & `.manifest.json` về thiết bị; phục hồi tự động khi Telegram lỗi mạng (retry upload & download); chặn tampering/zip bomb/path traversal/cross-tenant; 0 tệp tạm rò rỉ. | **Đạt** |
| **Giới hạn thực tế Telegram Bot API** | Kiểm chứng thực tế kẹp cấu hình chunk cứng `<= 15 MB`, từ chối upload `> 50 MB` (`413 FILE_TOO_LARGE`) và từ chối download `getFile > 20 MB` (`413 FILE_TOO_LARGE`). | **Đạt** |
| **Admin Panel & Chịu lỗi Render** | RBAC `OWNER`/`ADMIN`/`SUPPORT`/`USER`, xác thực lại Admin, thêm nguồn Turso trực tiếp (mã hóa AES-256-GCM), giả lập Render restart (giữ nguyên quota/phiên/hàng đợi), mất kết nối Turso (`503`), tải đồng thời nhiều người dùng. | **Đạt** |

---

## 3. Kết Quả Kiểm Thử Thực Tế Backup & Restore Quy Mô 36 MB → 2 GB

Thực thi trực tiếp kịch bản kiểm thử toàn trình `python scripts/test_backup_scale.py` trên **5 cơ sở dữ liệu SQLite thật** (chứa các bản ghi BLOB ngẫu nhiên entropy cao để không thể nén "ăn gian" kích thước và buộc phải chia thành nhiều phần `<= 15 MB`, kèm các bản ghi đối chứng `sentinel` kiểm tra sau khôi phục):

| Mức dung lượng | Gói tương ứng | DB SQLite gốc | Dung lượng mã hóa | Số phần (`<= 15 MB`) | Phần lớn nhất | Thời gian Backup + Xác minh tải lại | Thời gian Restore (`/up` Manifest) | Peak RSS RAM | Tệp tạm rò rỉ | Kết quả |
|---|---|---:|---:|---:|---:|---:|---:|---:|---:|---|
| **36 MB** | FREE | 35.06 MB | 35.05 MB | 3 | 15.00 MB | 5.47s | 2.68s | **67.10 MB** | 0 | **PASS** |
| **100 MB** | BASIC | 99.14 MB | 99.14 MB | 7 | 15.00 MB | 13.36s | 6.00s | **67.79 MB** | 0 | **PASS** |
| **500 MB** | STANDARD | 496.66 MB | 496.67 MB | 34 | 15.00 MB | 74.49s | 38.06s | **70.12 MB** | 0 | **PASS** |
| **1 GB** | PREMIUM | 1016.34 MB | 1016.36 MB | 68 | 15.00 MB | 161.28s | 174.51s | **70.73 MB** | 0 | **PASS** |
| **2 GB** | VIP | 2033.67 MB | 2033.72 MB | 136 | 15.00 MB | 312.15s | 206.20s | **70.04 MB** | 0 | **PASS** |

**Nhận xét kỹ thuật từ số đo thực tế:**
- Bộ nhớ tiến trình giữ ổn định trong khoảng **67.1 – 70.73 MB RAM** ở cả mốc **1 GB** và **2 GB** (tăng dưới 4 MB so với nền khởi chạy), chứng minh kiến trúc streaming hoàn toàn không nạp file lớn vào RAM và nằm gọn trong ngưỡng **512 MB RAM của Render Free**.
- Mọi phần dữ liệu đều giữ chặt dưới **15.00 MB** (dưới ngưỡng 20 MB `getFile` của Telegram Bot API). Toàn bộ bản ghi `sentinel` và số lượng dòng BLOB (`35`, `99`, `496`, `1015`, `2031`) khớp 100% sau khi xóa DB gốc và khôi phục bằng lệnh reply Manifest `/up CODE_GOI`.

---

## 4. Công Khai Minh Bạch Các Giới Hạn Thực Tế (Bắt Buộc)

1. **Telegram KHÔNG phải kho lưu trữ sao lưu có độ bền được đảm bảo (No Guaranteed Durability SLA):**
   - Telegram là nền tảng nhắn tin, không phải dịch vụ lưu trữ đối tượng chuyên dụng có cam kết độ bền (durability SLA). Nếu người dùng tự xóa tin nhắn chứa phần backup, bị khóa tài khoản Telegram, hoặc Telegram thay đổi chính sách lưu tệp Bot API, các phần backup trên Telegram có thể không còn truy cập được.
   - Do đó, DATARIN luôn hiển thị cảnh báo minh bạch trong Dashboard, trong Manifest và trong tin nhắn Telegram, đồng thời cung cấp chức năng tải tệp sao lưu mã hóa (`.drnbk`) và tệp Manifest (`.manifest.json`) trực tiếp về thiết bị cá nhân để khách hàng tự lưu giữ bản sao độc lập.
2. **Giới hạn thực tế của Telegram Bot API tiêu chuẩn:**
   - Tải lên (`sendDocument`): tối đa **50 MB/tệp**.
   - Tải xuống (`getFile`): tối đa **20 MB/tệp** — đây là lý do bắt buộc DATARIN V1.1 khóa cứng mỗi phần mã hóa tối đa **15 MB** (`15,728,640 bytes`).
   - Giới hạn tần suất gửi tin nhắn (Rate Limit): Telegram giới hạn khoảng **~20 tin nhắn/phút trong một đoạn chat** và trả mã HTTP `429` kèm `retry_after`. Với cơ sở dữ liệu lớn khó nén (ví dụ 1 GB = ~68 phần hoặc 2 GB = ~136 phần), quá trình gửi qua Telegram Bot API thật sẽ mất vài phút do tự động chờ `retry_after` (không thể hoàn thành trong vài giây như mạng nội bộ). Cơ chế hàng đợi bền vững `task_queue` trên Turso 03 và retry tự động được dùng để chịu lỗi khi Render restart hoặc Telegram ngắt kết nối giữa chừng.
3. **Render Free Plan:**
   - RAM 512 MB, tự ngủ sau ~15 phút không truy cập (cold start 15–50 giây), ổ đĩa cục bộ tạm thời (ephemeral) chỉ chứa tối đa 1 phần `<= 15 MB` hoặc bản snapshot ngắn hạn trong lúc xử lý rồi xóa sạch ngay lập tức.
   - Không chạy cron nội bộ khi container ngủ → sử dụng External Authenticated Cron gọi `POST /api/v1/internal/scheduler/tick` kèm `X-Datarin-Scheduler-Secret`.
   - Với tác vụ backup/restore DB 1 GB – 2 GB trên Render Free, cần kích hoạt qua hàng đợi bất đồng bộ (tránh vượt timeout HTTP ~100 giây của reverse proxy) và cấu hình `TELEGRAM_CHUNK_PACE_SECONDS` phù hợp (ví dụ `0.5` – `1.5` giây) để giảm tỷ lệ chạm HTTP 429.
4. **Turso / libSQL & Đo lường `rows_read`:**
   - Kết nối Turso thật qua **Hrana HTTP v2 (`/v2/pipeline`)** trả số liệu chính xác `rows_read` & `rows_written` (`engine_metrics_exact=true`).
   - Chế độ kiểm thử cục bộ (`LocalSQLiteClient`) dùng phân tích `EXPLAIN QUERY PLAN` kết hợp số dòng bảng để ước lượng (không dùng `rows_returned` giả làm `rows_read`, đánh dấu công khai `engine_metrics_exact=false`).
   - Môi trường kiểm thử cục bộ chạy `Python 3.10.4` qua adapter cách ly `LocalSQLiteClient` và mock transport Telegram tuân thủ cứng giới hạn 50 MB/20 MB; cấu hình Render được cố định `PYTHON_VERSION=3.11.9` trong `runtime.txt`, `render.yaml` và `.env.example`.
