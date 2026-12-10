# Hướng Dẫn Cấu Hình Cloudflare (DNS Proxy, WAF, Turnstile & Origin Protection)

## 1. Cấu hình DNS & HTTPS
1. Thêm tên miền vào Cloudflare và trỏ bản ghi **CNAME** (bật **Proxied — đám mây cam**):
   - `datarin.your-domain.com` → `<your-render-service>.onrender.com`
   - `db.your-domain.com` → `<your-render-service>.onrender.com`
2. Trong mục **SSL/TLS → Overview**: chọn **Full (Strict)**.
3. Trong **SSL/TLS → Edge Certificates**: bật **Always Use HTTPS**, bật **Minimum TLS Version: 1.2**. Sau khi xác minh HTTPS ổn định, ứng dụng tự gửi header `Strict-Transport-Security`.

## 2. Cấu hình Cloudflare Turnstile
1. Vào Cloudflare Dashboard → **Turnstile → Add Widget**.
2. Thêm tên miền `datarin.your-domain.com`, chọn chế độ **Managed**.
3. Điền `TURNSTILE_SITE_KEY` (công khai) và `TURNSTILE_SECRET_KEY` (chỉ backend) vào Render Env.

## 3. Bảo vệ Origin Render chống truy cập vòng qua Cloudflare (Origin Bypass)
Để ngăn kẻ tấn công gọi thẳng vào `https://<service>.onrender.com` bỏ qua WAF/Rate Limit của Cloudflare:
1. Sinh chuỗi ngẫu nhiên dài 64 ký tự và đặt vào Render Env: `ORIGIN_AUTH_SECRET=<chuỗi_bí_mật>`.
2. Vào Cloudflare Dashboard → **Rules → Transform Rules → Modify Request Header**:
   - **When incoming requests match:** All incoming requests (hoặc theo Hostname `datarin.your-domain.com` / `db.your-domain.com`).
   - **Set static header:** `X-Datarin-Origin-Secret` = `<chuỗi_bí_mật>`.
3. Khi `ORIGIN_AUTH_SECRET` được bật ở `APP_ENV=production`:
   - Mọi request đi thẳng vào Render không có header hợp lệ đều bị chặn ngay bằng `403 ACCESS_DENIED` (ngoại trừ `/api/v1/health` cho Render healthcheck và `/api/v1/telegram/webhook` vốn đã xác thực bằng `X-Telegram-Bot-Api-Secret-Token`).
   - Backend chỉ tin cậy `CF-Connecting-IP` sau khi đã xác minh header origin secret!

> **Giới hạn kỹ thuật minh bạch:** Gói Render Free không hỗ trợ IP Firewall/mTLS ở tầng hạ tầng mạng. Vì vậy bảo vệ origin hoạt động ở tầng HTTP header secret kết hợp giữ bí mật tên miền `.onrender.com` và duy trì đầy đủ toàn bộ lớp xác thực/rate-limit/Turnstile ngay trong backend FastAPI.

## 4. WAF & Rate Limiting Rule (Trong phạm vi Cloudflare Free)
- Tạo Rate Limiting Rule cho `/api/v1/auth/login` và `/api/v1/auth/register` (ví dụ 20 req / 10 giây mỗi IP).
- Bật **Bot Fight Mode** ở mức cơ bản (lưu ý không chặn webhook từ dải IP Telegram API và External Cron).
