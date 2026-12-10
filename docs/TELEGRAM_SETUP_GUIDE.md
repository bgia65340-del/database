# Hướng Dẫn Telegram Bot Webhook, Backup Chia Phần <= 15 MB & Manifest `/up` (V1.1 NO-R2)

## 1. Giới Hạn Thực Tế Của Telegram Bot API & Tuyên Bố Độ Bền
- **Giới hạn tải lên (`sendDocument`):** Tối đa **50 MB** mỗi tệp.
- **Giới hạn tải xuống (`getFile`):** Tối đa **20 MB** mỗi tệp qua Bot API tiêu chuẩn.
- **Quyết định kỹ thuật DATARIN V1.1:** Chia mọi bản backup sau khi nén Gzip & mã hóa AES-256-GCM thành các phần tối đa **15 MB** (`15,728,640 bytes`). Nhờ luôn nhỏ hơn ngưỡng 20 MB của `getFile`, hệ thống có thể **tự động tải lại 100% các phần** trực tiếp qua Telegram Bot API tiêu chuẩn mà không cần R2/S3 hay Local Bot API Server.
- **Giới hạn tốc độ gửi tin (Rate Limit):** Telegram giới hạn khoảng ~20 tin nhắn/phút trong một đoạn chat riêng và trả mã HTTP `429` kèm `retry_after`. `TelegramService` tích hợp sẵn pacing (`TELEGRAM_CHUNK_PACE_SECONDS`) và tự động chờ đúng `retry_after` + exponential backoff. Với database rất lớn (1 GB – 2 GB tạo nhiều chục phần 15 MB), nên chạy qua hàng đợi nền `task_queue` để tránh timeout HTTP.
- **Khuyến cáo trung thực về độ bền:** Telegram **không** phải kho lưu trữ backup có cam kết độ bền (SLA durability). Tin nhắn/tệp có thể mất nếu người dùng tự xóa lịch sử chat, bị khóa tài khoản Telegram hoặc thay đổi chính sách phía Telegram. Khách hàng luôn có nút tải tệp `.drnbk` và `.manifest.json` về thiết bị cá nhân tại Dashboard.

## 2. Đăng Ký Webhook Có Xác Thực Secret Token
```bash
curl -X POST "https://api.telegram.org/bot${TELEGRAM_BOT_TOKEN}/setWebhook" \
  -H "Content-Type: application/json" \
  -d '{
    "url": "https://datarin.your-domain.com/api/v1/telegram/webhook",
    "secret_token": "'"${TELEGRAM_WEBHOOK_SECRET}"'",
    "allowed_updates": ["message"]
  }'
```

## 3. Quy Trình Backup & Khôi Phục Tự Động Bằng Tệp Manifest
1. **Khi tạo backup (`/backup` hoặc hết hạn gói):**
   - Hệ thống nén Gzip + mã hóa AES-256-GCM theo luồng, chia thành các phần `part0001..partNNNN` (mỗi phần <= 15 MB) và gửi lên Telegram.
   - Ghi nhận ngay `telegram_file_id`, `telegram_message_id`, `part_index`, `chunk_sha256`, `backup_id` vào bảng `backup_chunks` trên **Turso 03**.
   - Gửi tệp cuối cùng **`{db_name}_{backup_id}.manifest.json`** có chữ ký HMAC-SHA256 chứa bản đồ toàn bộ các phần.
   - **Tự động tải ngược lại** Manifest + tất cả các phần từ Telegram, ghép luồng, giải mã và kiểm tra `PRAGMA integrity_check == 'ok'` trước khi đánh dấu `VERIFIED_RESTORABLE` (`download_verified=1`, `restore_verified=1`).
   - Giữ nguyên database gốc tối thiểu **72 giờ** sau khi xác minh thành công.
2. **Khôi phục tự động (`/up CODE_GOI`):**
   - Người dùng chỉ cần **reply trực tiếp vào tệp Manifest** trên Telegram kèm lệnh `/up CODE_GOI` (không phải gửi lại từng phần thủ công).
   - Hệ thống xác minh Telegram ID, quyền sở hữu, mã gói 1 lần, dung lượng gói mới, đối chiếu Manifest với `backup_chunks` trên Turso 03, tự động tải toàn bộ phần `1..N`, ghép & giải mã streaming, kiểm tra toàn vẹn rồi kích hoạt database mới.
