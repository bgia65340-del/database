# Hướng Dẫn Cấu Hình Telegram Bot Webhook & Khôi Phục `/up`

## 1. Tạo Bot với @BotFather
1. Mở Telegram, nhắn cho `@BotFather` lệnh `/newbot`.
2. Đặt tên hiển thị (ví dụ `DATARIN Cloud Bot`) và username (ví dụ `DatarinCloudBot`).
3. Lưu `TELEGRAM_BOT_TOKEN` vào Render Environment Variables (tuyệt đối không lưu trong mã nguồn).
4. Đặt danh sách lệnh gợi ý trong `@BotFather` (`/setcommands`):
   ```text
   start - Khởi động DATARIN Bot
   link - Liên kết tài khoản (/link CODE)
   status - Kiểm tra gói dịch vụ & thời hạn
   usage - Xem dòng đọc, dòng ghi, dung lượng
   db - Danh sách database
   backup - Tạo bản sao lưu mã hóa
   up - Reply vào file backup cũ để khôi phục (/up CODE)
   renew - Hướng dẫn gia hạn
   plans - Xem bảng giá dịch vụ
   balance - Xem số dư ví VNĐ
   unlink - Hủy liên kết Telegram có xác thực
   help - Hướng dẫn sử dụng
   ```

## 2. Đăng Ký Webhook Có Xác Thực Secret Token
Không chạy polling trên Render Free. Đăng ký Webhook 1 lần sau khi deploy xong:

```bash
curl -X POST "https://api.telegram.org/bot${TELEGRAM_BOT_TOKEN}/setWebhook" \
  -H "Content-Type: application/json" \
  -d '{
    "url": "https://datarin.your-domain.com/api/v1/telegram/webhook",
    "secret_token": "'"${TELEGRAM_WEBHOOK_SECRET}"'",
    "allowed_updates": ["message"]
  }'
```

Backend xác minh `X-Telegram-Bot-Api-Secret-Token` bằng so sánh constant-time trước khi xử lý mọi update.

## 3. Quy Trình Liên Kết & Khôi Phục Cho Khách Hàng
1. **Liên kết:** Vào Dashboard → **Telegram & Bảo mật** → bấm **Tạo mã liên kết** → gửi `/link LINKXXXXXXXX` cho Bot.
2. **Nhận Backup:** Khi tạo thủ công (`/backup`) hoặc khi gói hết hạn, Bot gửi file `.drnbk` đã nén Gzip + mã hóa AES-256-GCM + checksum SHA-256.
   - File <= 42 MB: gửi trực tiếp qua Telegram **và** lưu song song lên kho mã hóa S3/R2.
   - File > 42 MB: tự động chia phần mã hóa nhỏ (15 MB/phần) **và** gửi kèm liên kết tải bảo mật từ kho S3/R2 (không giả định Telegram Bot API truyền được file 1 GB đơn lẻ).
3. **Khôi phục (`/up CODE_GOI`):**
   - Sau khi mua gói mới đủ dung lượng, tạo mã khôi phục 1 lần trên Dashboard (hoặc dùng mã cấp ngay sau khi mua gói).
   - **Reply trực tiếp** vào file backup cũ trên Telegram và gửi: `/up RSTXXXXXXXXXX`.
   - Hệ thống kiểm tra Telegram ID, quyền sở hữu, mã gói 1 lần, dung lượng gói mới, SHA-256, giải mã, chống zip bomb/path traversal, kiểm tra `PRAGMA integrity_check` ở DB tạm rồi mới kích hoạt DB mới.
