# DATARIN — Database Cloud Platform V1.1 (NO-R2)

Nền tảng **Database as a Service (DBaaS)** hoàn chỉnh bằng **Python 3.11.9 + FastAPI**, triển khai trên **Render**, **Turso/libSQL (10 nguồn: 3 quản trị + 7 khách hàng)**, **Cloudflare (Proxy + Turnstile)**, thanh toán **VietQR tự động**, và hệ thống sao lưu mã hóa **AES-256-GCM chia phần tối đa 15 MB + tệp Manifest qua Telegram** (đã loại bỏ hoàn toàn phụ thuộc Cloudflare R2 và S3).

Không cần VPS. Không yêu cầu Docker. Không cần Cloudflare R2 / AWS S3.

## Điểm mới ở phiên bản V1.1 (NO-R2)

- **Loại bỏ hoàn toàn Cloudflare R2 & S3:** Không còn các biến `BACKUP_STORAGE_*`, không cần quản lý bucket S3/R2.
- **Không lưu backup lâu dài trên ổ đĩa Render:** Toàn bộ nén Gzip, mã hóa AES-256-GCM và chia phần tối đa **15 MB/phần** thực hiện theo dạng streaming hằng số RAM, xóa ngay file tạm sau khi gửi lên Telegram.
- **Turso 03 quản lý metadata đầy đủ:** Bảng `backups` và `backup_chunks` lưu `backup_id`, `telegram_file_id`, `telegram_message_id`, thứ tự từng phần (`part_index = 1..N`), `chunk_sha256`, `manifest_file_id`, `manifest_message_id`, `download_verified`, `restore_verified`.
- **Tệp Manifest có chữ ký HMAC + Tự động khôi phục `/up CODE_GOI`:** Chỉ cần reply trực tiếp vào tệp Manifest trên Telegram với lệnh `/up CODE_GOI` — backend tự động tải toàn bộ các phần từ Telegram, xác minh SHA-256 từng phần & tổng, giải mã, kiểm tra `PRAGMA integrity_check` và khôi phục database (không yêu cầu người dùng gửi lại từng phần thủ công).
- **Xác minh tải lại & khôi phục trước khi cho phép thu hồi DB gốc (>= 72h):** Không bao giờ xóa database gốc nếu chưa xác minh thành công cả `download_verified=1` và `restore_verified=1`.
- **Tải độc lập về thiết bị người dùng:** Hỗ trợ stream tải bản `.drnbk` và `.manifest.json` trực tiếp từ Telegram về máy cá nhân.
- **Minh bạch độ bền:** Telegram là kênh vận chuyển & lưu giữ tiện lợi, **không** phải kho backup có độ bền được đảm bảo (khách hàng luôn được khuyến nghị tải bản sao độc lập về thiết bị).

## Khởi chạy cục bộ & Production

```bash
# Development
cp .env.example .env
pip install -r requirements.txt
APP_ENV=development uvicorn app.main:app --host 127.0.0.1 --port 8000

# Render Production Start Command
uvicorn app.main:app --host 0.0.0.0 --port $PORT
```

## Tài liệu chi tiết

- [SECURITY.md](SECURITY.md) — Kiến trúc bảo mật 10 lớp
- [DEPLOY.md](DEPLOY.md) — Hướng dẫn triển khai tổng thể (NO-R2)
- [API-DOCS.md](API-DOCS.md) — Tài liệu REST API & mã lỗi
- [docs/RENDER_DEPLOY_GUIDE.md](docs/RENDER_DEPLOY_GUIDE.md) — Triển khai Render Free & External Cron
- [docs/TURSO_SETUP_GUIDE.md](docs/TURSO_SETUP_GUIDE.md) — Thiết lập 10 nguồn Turso
- [docs/CLOUDFLARE_SETUP_GUIDE.md](docs/CLOUDFLARE_SETUP_GUIDE.md) — DNS Proxy, WAF, Turnstile & Origin Auth
- [docs/TELEGRAM_SETUP_GUIDE.md](docs/TELEGRAM_SETUP_GUIDE.md) — Cấu hình Telegram Bot Webhook, giới hạn Bot API & Manifest `/up`
- [docs/SECURITY_TEST_REPORT.md](docs/SECURITY_TEST_REPORT.md) — Báo cáo kiểm thử bảo mật
- [docs/ACCEPTANCE_REPORT.md](docs/ACCEPTANCE_REPORT.md) — Báo cáo nghiệm thu & kiểm thử 36 MB / 100 MB / 500 MB / 1 GB / 2 GB
