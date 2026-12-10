# Hướng Dẫn Triển Khai Trên Render (Tối Ưu Gói Free & Production)

## 1. Cấu hình Web Service trên Render
1. Đẩy mã nguồn lên **Private GitHub Repository** (tuyệt đối không public repo chứa cấu hình nội bộ, tuyệt đối không commit `.env`).
2. Vào Render Dashboard → **New + → Blueprint** (chọn `render.yaml`) hoặc **Web Service**:
   - **Runtime:** Python 3 (`PYTHON_VERSION=3.11.9` đã cố định trong `runtime.txt` và `render.yaml`)
   - **Build Command:** `pip install --no-cache-dir -r requirements.txt`
   - **Start Command:** `uvicorn app.main:app --host 0.0.0.0 --port $PORT`
   - **Health Check Path:** `/api/v1/health`

## 2. Cấu hình Environment Variables trên Render
Sao chép danh sách khóa từ `.env.example` và điền giá trị thật trong mục **Environment** của Render:
- Bắt buộc `APP_ENV=production`, `DEBUG=false`.
- Sinh ngẫu nhiên >= 32 byte cho `SESSION_SECRET`, `MASTER_ENCRYPTION_KEY`, `TOKEN_HASH_SECRET`, `TELEGRAM_WEBHOOK_SECRET`, `ORIGIN_AUTH_SECRET`, `SCHEDULER_SECRET`.
- Điền đủ 3 cặp biến cho **Turso 01 (Auth)**, **Turso 02 (Billing)**, **Turso 03 (System)**.
- Điền thông tin **Cloudflare R2 / S3** cho `BACKUP_STORAGE_*` để không lưu dữ liệu quan trọng lên ổ đĩa tạm của Render.

## 3. Tối ưu tài nguyên & Giới hạn của Render Free
- **RAM 512 MB:** Ứng dụng sử dụng 1 `httpx.AsyncClient` dùng chung (tối đa 40 connection), Argon2id tinh chỉnh 32 MiB, streaming Gzip + AES-256-GCM theo khung 1 MiB (không nạp file lớn vào RAM) và giới hạn truy vấn đồng thời (40 global / 6 mỗi user).
- **Cold Start:** Gói Render Free tự ngủ sau ~15 phút không có truy cập (thời gian khởi động lại 15–50 giây). Trang `/status` công khai rõ đặc tính này.
- **Ổ đĩa tạm (Ephemeral Disk):** Tuyệt đối không dùng làm nơi lưu trữ lâu dài; tệp tạm export/backup luôn được xóa ngay sau khi stream xong.
- **Graceful Shutdown:** Khi Render restart/deploy, hook `lifespan` tự động gọi `quota.flush_all()` để đồng bộ toàn bộ bộ đếm quota xuống Turso 03.

## 4. Thiết lập External Authenticated Cron (Không phụ thuộc scheduler trong Render Free)
Tạo một lịch chạy định kỳ hợp lệ (ví dụ **Cloudflare Workers Cron Trigger** hoặc **GitHub Actions schedule** mỗi 5–10 phút):

```bash
curl -X POST "https://datarin.your-domain.com/api/v1/internal/scheduler/tick" \
  -H "X-Datarin-Scheduler-Secret: $SCHEDULER_SECRET"
```

Mỗi tick sẽ tự động và lũy đẳng (idempotent):
1. Đồng bộ bộ đếm quota xuống Turso 03.
2. Quét gói sắp hết hạn (3 ngày, 1 ngày) và gói hết hạn để khóa ghi & xếp hàng backup mã hóa.
3. Thực thi hàng đợi `task_queue` (tự động retry exponential backoff nếu lần trước thất bại).
4. Thu hồi database `GRACE_RETENTION` **chỉ khi** đã quá >= 72 giờ **và** có bản backup `VERIFIED_RESTORABLE`.
5. Đối soát đơn nạp tiền VietQR đang chờ qua Bank API.
