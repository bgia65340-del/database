# DATARIN — Database Cloud Platform V1.0

Nền tảng **Database as a Service (DBaaS)** hoàn chỉnh bằng **Python 3.11.9 + FastAPI**, thiết kế cho **Render**, **Turso/libSQL (10 nguồn: 3 quản trị + 7 khách hàng)**, **Cloudflare (Proxy + Turnstile)**, thanh toán **VietQR tự động**, và sao lưu mã hóa **AES-256-GCM qua Telegram Bot Webhook**.

Không cần VPS. Không yêu cầu Docker cho phiên bản V1.0.

## Kiến trúc tổng quan

- **3 Turso quản trị tách biệt**:
  - `Turso 01 (auth_db)`: tài khoản, mật khẩu Argon2id, phiên đăng nhập, 2FA TOTP, IP, liên kết Telegram, RBAC, lịch sử nhận Free.
  - `Turso 02 (billing_db)`: ví VNĐ (số nguyên tuyệt đối), bảng giá gói, add-on, mã giảm giá, đơn hàng VietQR, giao dịch chống trùng lặp, lịch sử gia hạn.
  - `Turso 03 (system_db)`: metadata database, 7+ nguồn Turso khách hàng (token mã hóa AES-256-GCM), API Token (HMAC-SHA256), bộ đếm quota nguyên tử, backups, mã khôi phục `/up`, hàng đợi tác vụ bền vững, security logs & audit logs.
- **7+ Nguồn Turso khách hàng**:
  - Cấp phát **database vật lý riêng biệt** cho từng khách hàng (tuyệt đối không dùng chung DB vật lý để chạy SQL tùy ý).
  - Admin thêm nguồn mới trực tiếp trên Admin Panel không cần deploy lại Render.
- **Database Gateway 11 bước** (`/v1/database/{db_id}/execute`, `/batch`, `/health`):
  - Chỉ lộ URL & Token mang thương hiệu nền tảng (`db_live_...`), ẩn hoàn toàn hạ tầng Turso.
  - Phân biệt minh bạch `rows_read`, `rows_written`, `rows_returned`, `api_requests`.
  - Hỗ trợ SDK chính thức tại `sdks/python/datarin_sdk.py` và `sdks/javascript/datarin-sdk.js`.
- **Backup & Restore Telegram**:
  - Cảnh báo tự động (3 ngày, 1 ngày, hết hạn, 85%, 95%, 100%).
  - Quy trình 11 bước khi hết hạn: khóa ghi → chờ truy vấn ghi xong → snapshot nhất quán → kiểm tra toàn vẹn → gzip + AES-256-GCM streaming → SHA-256 → gửi Telegram + lưu kho S3/R2 mã hóa → kiểm chứng khôi phục → lưu giữ DB gốc tối thiểu **72 giờ**.
  - Khôi phục qua Telegram reply `/up CODE_GOI` kèm chống zip bomb, path traversal, file giả mạo, tampering.

## Khởi chạy cục bộ (Development)

```bash
cp .env.example .env
pip install -r requirements.txt
APP_ENV=development uvicorn app.main:app --host 127.0.0.1 --port 8000
```

## Lệnh khởi chạy Production (Render)

```bash
uvicorn app.main:app --host 0.0.0.0 --port $PORT
```

## Tài liệu chi tiết trong dự án

- [SECURITY.md](SECURITY.md) — Kiến trúc bảo mật 10 lớp & danh mục kiểm tra
- [DEPLOY.md](DEPLOY.md) — Hướng dẫn triển khai tổng thể
- [API-DOCS.md](API-DOCS.md) — Tài liệu REST API & mã lỗi
- [docs/RENDER_DEPLOY_GUIDE.md](docs/RENDER_DEPLOY_GUIDE.md) — Triển khai & tối ưu Render Free + External Cron
- [docs/TURSO_SETUP_GUIDE.md](docs/TURSO_SETUP_GUIDE.md) — Thiết lập 10 nguồn Turso & kiểm tra quyền thương mại
- [docs/CLOUDFLARE_SETUP_GUIDE.md](docs/CLOUDFLARE_SETUP_GUIDE.md) — DNS Proxy, WAF, Turnstile & Origin Auth
- [docs/TELEGRAM_SETUP_GUIDE.md](docs/TELEGRAM_SETUP_GUIDE.md) — Tạo Bot, Webhook Secret & liên kết tài khoản
- [docs/SECURITY_TEST_REPORT.md](docs/SECURITY_TEST_REPORT.md) — Báo cáo kiểm thử bảo mật thực tế
- [docs/ACCEPTANCE_REPORT.md](docs/ACCEPTANCE_REPORT.md) — Báo cáo nghiệm thu & công khai giới hạn hạ tầng
