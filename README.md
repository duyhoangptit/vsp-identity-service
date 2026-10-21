# identity-service

Dịch vụ định danh và phân quyền (BC-16) của Ticket Platform: đăng nhập khách bằng SĐT + OTP, phiên, JWT ES256 + refresh token xoay vòng, RBAC/ABAC cho nhân viên.

- Hướng dẫn phát triển + thiết kế đầy đủ: [CLAUDE.md](CLAUDE.md)
- Tài liệu thô (ERD, kiến trúc, SQL tham chiếu, đề xuất cho passenger, chuẩn bị ví): [docs/](docs/)

## Chạy local
```bash
docker compose up -d
mvn spring-boot:run -Dspring-boot.run.profiles=local
```
Gọi thử (mã OTP in ra log vì `provider=log`):
```bash
curl -X POST localhost:8080/api/v1/auth/otp/send -H 'Content-Type: application/json' -d '{"phone":"0912345678"}'
curl -X POST localhost:8080/api/v1/auth/otp/verify -H 'Content-Type: application/json' \
  -d '{"phone":"0912345678","otp":"<mã trong log>","channel":"APP","deviceRef":"dev-1"}'
```
JWKS: `GET /t/ticket-customer/.well-known/jwks.json`.

## Test
`mvn verify` (unit, ArchUnit, Modulith). Tình trạng cài đặt và phần chưa làm: CLAUDE.md mục A.5.
