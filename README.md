# Bài tập 10 — JWT, Nimbus JOSE + JWT & Quản lý Token trong Database

Repository hoàn chỉnh cho **Bài tập 10 (14/12/2026)** — môn Lập trình Web (`WEPR330479`, HCMUTE):

- **Sinh viên:** Mai Anh Khoa (MSSV: `24110027`)
- **Công nghệ:** Java 21, Spring Boot `3.5.5`, Spring Security 6, Spring Data JPA, Thymeleaf + Bootstrap 5 + jQuery AJAX, JJWT `0.12.6` (Bài 1), **Nimbus JOSE + JWT `9.47`** (Bài 2 & 3), H2 mặc định / MySQL (qua `.env`).

---

## Cấu trúc dự án

| Thư mục | Yêu cầu đáp ứng | Port | Tài khoản mẫu |
| --- | --- | --- | --- |
| [`bai1-jwt-jjwt`](./bai1-jwt-jjwt) | **Yêu cầu 1:** Làm bài tập ví dụ trong bài giảng `04_JWT.pdf` (JJWT `0.12.6`, `JwtService`, `JwtAuthenticationFilter`, `GlobalExceptionHandler`, API `/auth/signup`, `/auth/login`, `/users/me`, `/users/` và giao diện AJAX `/login`, `/user/profile`) | `8005` | `trungnh@hcmute.edu.vn` / `123456` |
| [`bai2-3-nimbus-jwt-token-management`](./bai2-3-nimbus-jwt-token-management) | **Yêu cầu 2 & 3:** Thay thế hoàn toàn JJWT bằng **Nimbus JOSE + JWT** (`SignedJWT`, `JWTClaimsSet`, `JWSHeader`, `MACSigner`, `MACVerifier`) + **Quản lý Token trong Database** (bảng `tokens` lưu `jti`, `token`, `tokenType`, `revoked`, `expired`, `issuedAt`, `expiresAt`, `revokedAt`; hỗ trợ Refresh Token Rotation, Revoke Token, Logout, Revoke All và giao diện AJAX quản lý token trực quan) | `8006` | `trungnh@hcmute.edu.vn` / `123456` (`ROLE_USER`), `admin@hcmute.edu.vn` / `123456` (`ROLE_ADMIN`) |

---

## Các API chính (Bài 2 & 3 — Nimbus + Token DB)

| Method | Endpoint | Mô tả |
| --- | --- | --- |
| `POST` | `/auth/signup` | Đăng ký tài khoản mới (`email`, `password`, `fullName`) |
| `POST` | `/auth/login` | Đăng nhập, sinh cặp `accessToken` + `refreshToken` bằng Nimbus HS256 và lưu vào bảng `tokens` |
| `POST` | `/auth/refresh` | Xác thực `refreshToken` bằng Nimbus + kiểm tra DB (`!revoked && !expired`), thu hồi cặp cũ (token rotation) và cấp cặp mới |
| `POST` | `/auth/revoke` | Thu hồi 1 token cụ thể trong database (`revoked = true`, `expired = true`, `revokedAt = now`) |
| `POST` | `/auth/logout` | Đăng xuất & thu hồi đồng thời Access Token và Refresh Token trong database |
| `POST` | `/auth/revoke-all` | Thu hồi toàn bộ token đang hoạt động của user hiện tại |
| `GET` | `/users/me` | Lấy thông tin user đang xác thực (chỉ chấp nhận Access Token hợp lệ và chưa bị revoke trong DB) |
| `GET` | `/users/` | Lấy danh sách toàn bộ user |
| `GET` | `/tokens/me` | Xem danh sách token của user đang lưu trong bảng `tokens` |
| `POST` | `/tokens/{jti}/revoke` | Thu hồi trực tiếp một token theo `jti` trong database |

---

## Hướng dẫn chạy & kiểm thử

```powershell
# Chạy unit/integration test Bài 1 (JJWT)
cd bai1-jwt-jjwt
mvn test

# Chạy unit/integration test Bài 2 & 3 (Nimbus + Refresh/Revoke DB)
cd ../bai2-3-nimbus-jwt-token-management
mvn test

# Chạy ứng dụng locally (mặc định dùng H2 chế độ MySQL, không cần cài đặt thêm)
cd bai1-jwt-jjwt
mvn spring-boot:run   # -> http://localhost:8005/login

cd ../bai2-3-nimbus-jwt-token-management
mvn spring-boot:run   # -> http://localhost:8006/login
```

Để chuyển sang **MySQL**, sao chép file `.env.example` thành `.env` trong thư mục tương ứng và điền thông tin kết nối.
