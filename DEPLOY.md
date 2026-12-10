# DEPLOY.md — Hướng Dẫn Triển Khai Nhanh DATARIN V1.0

## Thứ tự triển khai chuẩn (Không dùng VPS, không cần Docker)

1. **Thiết lập 10 nguồn Turso** (3 quản trị + 7 khách hàng): xem chi tiết tại [docs/TURSO_SETUP_GUIDE.md](docs/TURSO_SETUP_GUIDE.md).
2. **Tạo kho lưu trữ backup mã hóa** (Cloudflare R2 hoặc Backblaze B2 S3-compatible) để lưu song song cùng Telegram và hỗ trợ file backup lớn > 42 MB.
3. **Tạo Telegram Bot & Secret Webhook**: xem [docs/TELEGRAM_SETUP_GUIDE.md](docs/TELEGRAM_SETUP_GUIDE.md).
4. **Triển khai Backend + Frontend trên Render** sử dụng `render.yaml` và Start Command:
   ```bash
   uvicorn app.main:app --host 0.0.0.0 --port $PORT
   ```
   Xem chi tiết tại [docs/RENDER_DEPLOY_GUIDE.md](docs/RENDER_DEPLOY_GUIDE.md).
5. **Cấu hình Cloudflare DNS Proxy, WAF, Turnstile & Origin Header Secret**: xem [docs/CLOUDFLARE_SETUP_GUIDE.md](docs/CLOUDFLARE_SETUP_GUIDE.md).
6. **Cài External Cron Scheduler** (Cloudflare Workers Cron / GitHub Actions / cron-job.org) gọi `POST https://your-domain.com/api/v1/internal/scheduler/tick` mỗi 5–10 phút với header `X-Datarin-Scheduler-Secret`.
7. **Đăng nhập tài khoản OWNER**, bật **2FA TOTP**, vào `/admin` → tab **Nguồn Turso** để nhập và kiểm tra kết nối 7 nguồn Turso khách hàng (lưu mã hóa AES-256-GCM không cần deploy lại Render), sau đó xóa `BOOTSTRAP_OWNER_PASSWORD` khỏi Render Env.

## Tạo khóa mật mã an toàn

```bash
python -c "import secrets, base64; print('SESSION_SECRET=' + secrets.token_hex(32)); print('TOKEN_HASH_SECRET=' + secrets.token_hex(32)); print('MASTER_ENCRYPTION_KEY=' + base64.urlsafe_b64encode(secrets.token_bytes(32)).decode())"
```
