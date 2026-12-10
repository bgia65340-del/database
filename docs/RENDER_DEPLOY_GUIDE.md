# Hướng Dẫn Triển Khai Trên Render (DATARIN V1.1 NO-R2)

## 1. Cấu hình Web Service trên Render
1. Đẩy mã nguồn lên **Private GitHub Repository** (tuyệt đối không commit `.env`).
2. Render Dashboard → **New + → Blueprint** (`render.yaml`) hoặc **Web Service**:
   - **Runtime:** Python `3.11.9` (`runtime.txt` và `render.yaml`)
   - **Build Command:** `pip install --no-cache-dir -r requirements.txt`
   - **Start Command:** `uvicorn app.main:app --host 0.0.0.0 --port $PORT`
   - **Health Check Path:** `/api/v1/health`

## 2. Cấu hình Environment Variables trên Render
Sao chép khóa từ `.env.example` (đã loại bỏ hoàn toàn các biến `BACKUP_STORAGE_*` / R2 / S3):
- Bắt buộc `APP_ENV=production`, `DEBUG=false`.
- Sinh ngẫu nhiên >= 32 byte cho `SESSION_SECRET`, `MASTER_ENCRYPTION_KEY`, `TOKEN_HASH_SECRET`, `TELEGRAM_WEBHOOK_SECRET`, `ORIGIN_AUTH_SECRET`, `SCHEDULER_SECRET`.
- Điền đủ 3 cặp biến cho **Turso 01 (Auth)**, **Turso 02 (Billing)**, **Turso 03 (System — đồng thời lưu metadata `backups` & `backup_chunks`)**.
- Điền `TELEGRAM_BOT_TOKEN`, `TELEGRAM_WEBHOOK_SECRET`, `TELEGRAM_BOT_USERNAME`.

## 3. Tối ưu tài nguyên & Giới hạn thực tế trên Render Free
- **RAM 512 MB:** Ứng dụng nén Gzip (streaming zlib) + mã hóa AES-256-GCM khung 1 MiB + cắt trực tiếp thành các phần <= **15 MB** và xóa ngay từng file tạm sau khi gửi lên Telegram. Tại mỗi thời điểm chỉ tồn tại tối đa 1 phần tạm <= 15 MB, không nạp toàn bộ database lớn (500 MB / 1 GB / 2 GB) vào RAM.
- **Ổ đĩa tạm (Ephemeral Disk):** Không lưu backup lâu dài trên ổ đĩa Render; mọi tệp tạm snapshot/chunk/verify đều được dọn sạch trong khối `finally:`.
- **Cold Start & Retry:** Nếu Render restart hoặc mất kết nối Telegram giữa chừng, tác vụ trong bảng `task_queue` (Turso 03) tự phục hồi lock quá hạn và chạy retry với exponential backoff.
- **External Authenticated Cron:** Kích hoạt mỗi 5–10 phút bằng Cloudflare Workers Cron / GitHub Actions:
  ```bash
  curl -X POST "https://datarin.your-domain.com/api/v1/internal/scheduler/tick" \
    -H "X-Datarin-Scheduler-Secret: $SCHEDULER_SECRET"
  ```
