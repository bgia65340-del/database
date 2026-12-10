# Hướng Dẫn Cấu Hình 10 Nguồn Turso (3 Quản Trị + 7 Khách Hàng)

> **Lưu ý tuân thủ nhà cung cấp (Bắt buộc):** Kiểm tra rõ điều khoản sử dụng thương mại (commercial terms), hạn mức số database, dung lượng và dòng đọc/ghi của từng tổ chức Turso trước khi đưa vào vận hành. DATARIN **không** chứa cơ chế né giới hạn nhà cung cấp.

## Phần A: Khởi tạo 3 Database Quản Trị (Turso 01, 02, 03)

Sử dụng Turso CLI chính thức:

```bash
turso auth login

# 1. Turso 01 - Auth & Identity
turso db create datarin-auth
turso db show datarin-auth --url
turso db tokens create datarin-auth

# 2. Turso 02 - Billing & Finance
turso db create datarin-billing
turso db show datarin-billing --url
turso db tokens create datarin-billing

# 3. Turso 03 - System, Metadata, Quota, Queue & Logs
turso db create datarin-system
turso db show datarin-system --url
turso db tokens create datarin-system
```

Điền 6 giá trị URL/Token tương ứng vào Render Environment Variables:
- `TURSO_AUTH_DB_URL`, `TURSO_AUTH_DB_TOKEN`
- `TURSO_BILLING_DB_URL`, `TURSO_BILLING_DB_TOKEN`
- `TURSO_SYSTEM_DB_URL`, `TURSO_SYSTEM_DB_TOKEN`

Khi ứng dụng khởi chạy lần đầu, bộ migrator (`app/db/migrator.py`) sẽ tự động chạy migration idempotent cho cả 3 database và nạp sẵn bảng giá 5 gói, 7 add-on và 7 bản ghi nguồn khách hàng (`turso-pool-01` .. `turso-pool-07`).

## Phần B: Cấu Hình 7 Nguồn Turso Dành Cho Khách Hàng

1. Với mỗi tổ chức/nhóm thương mại Turso được cấp phép tạo database riêng:
   ```bash
   turso org switch <org-slug>
   turso auth api-tokens mint datarin-provisioner
   ```
2. Đăng nhập vào **Admin Panel** (`/admin`) bằng tài khoản `OWNER` hoặc `ADMIN`.
3. Xác thực lại phiên (`🔐 Xác thực lại`), mở tab **Nguồn Turso (7+)**.
4. Cập nhật 7 nguồn mặc định hoặc thêm nguồn mới (`turso-pool-08`, ...) trực tiếp trên giao diện mà **không cần deploy lại Render**:
   - Nhập `Org Slug`, `Group Name`, `Platform API Token`, hạn mức dung lượng (MB), số DB tối đa, hạn mức dòng đọc/ghi.
   - Đánh dấu xác nhận đã kiểm tra quyền sử dụng thương mại.
   - Hệ thống gọi API Turso để kiểm tra kết nối sống, mã hóa token bằng **AES-256-GCM** trước khi lưu vào Turso 03 và **không bao giờ hiển thị lại token bản rõ**.
5. Quản lý trạng thái nguồn an toàn:
   - `ACTIVE`: cho phép cấp phát database mới.
   - `FULL`: tự động bật khi hết dung lượng/số DB, ngừng cấp phát mới.
   - `DRAINING`: giữ nguyên DB đang chạy nhưng không cấp phát DB mới.
   - `MAINTENANCE` / `OFFLINE`: bảo trì tạm thời (hệ thống **không bao giờ** tự động xóa hoặc tự di chuyển DB khách hàng khi nguồn lỗi).
