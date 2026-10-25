# Đề xuất: mã hoá trường nhạy cảm trong lệnh gửi OTP bằng JWE

| | |
|---|---|
| Trạng thái | ĐỀ XUẤT, chờ đội notification xác nhận |
| Phạm vi | Lệnh `NOTIFICATION_REQUESTED` trên `<env>.notification.otp.requested.v1` (một topic cho mọi kênh; kênh nằm trong `delivery_profile.channels`) |
| Bên gửi | identity-service (và các service khác muốn gửi OTP) |
| Bên nhận | Hệ thống notification vệ tinh (SMS, email, push) |

## 1. Vấn đề

Lệnh gửi OTP mang **SĐT, email và mã OTP dạng rõ**. Chúng đi qua nhiều chỗ lưu mà không ai kiểm soát hết:

- `platform.outbox` của bên gửi (cả WAL, replica và backup PITR).
- Log của Kafka broker, mirror giữa các cluster, công cụ xem topic như kafka-ui.
- Log và DLQ của hệ thống notification.

Xoá hàng outbox sau khi gửi không giải quyết được, vì dữ liệu vẫn nằm trong WAL, backup và Kafka. Cách xử lý tận gốc là chỉ để **bản mã** đi qua mọi chỗ trên. Bên duy nhất giải mã được là hệ thống notification, ngay trước khi gọi nhà mạng.

## 2. Quyết định đề xuất

1. **Mã hoá bất đối xứng theo bên nhận.** Mỗi môi trường có một cặp khoá EC P-256 của hệ thống notification.
   - Private key nằm trong Vault của notification. Bên gửi chỉ giữ **public key**.
   - Lộ public key không làm lộ dữ liệu, nên **không cần cấp khoá riêng cho từng client gửi**. Thêm một service gửi mới không phải tạo khoá mới.
2. **Không dùng một khoá AES dùng chung giữa các service.** Bất kỳ service nào bị chiếm cũng giải mã được OTP của mọi service khác, và xoay khoá phải phối hợp với tất cả cùng lúc.
3. **Không tách khoá theo kênh** (SMS, email, push) khi cả ba kênh do cùng một hệ thống giải mã. Tách khoá lúc đó không thêm được lớp bảo vệ nào. Chỉ tách nếu sau này mỗi kênh là một hệ thống riêng, có Vault riêng.
4. **Định dạng JWE compact** (RFC 7516):
   - `alg = ECDH-ES+A256KW`, `enc = A256GCM`.
   - Có thư viện ở mọi ngôn ngữ: Java dùng Nimbus JOSE (identity-service đã có), Node dùng `jose`, Go dùng `go-jose`, Python dùng `jwcrypto`.
5. **Xác thực bên gửi** dựa vào mTLS và ACL ghi của Kafka (chỉ service được phép mới produce vào topic). Ký payload (JWS lồng JWE) là tuỳ chọn, chỉ cần khi muốn chứng minh nguồn gửi ở tầng ứng dụng.

## 3. Định dạng lệnh

Các trường dùng để định tuyến vẫn để rõ, để notification định tuyến, đặt ưu tiên và bỏ lệnh quá hạn mà không cần giải mã. Các trường nhạy cảm gộp vào một trường `secure`.

```json
{
  "event_id": "evt_01JB...",
  "event_type": "NOTIFICATION_REQUESTED",
  "trace_id": "trace_01JB...",
  "timestamp": "2026-10-23T20:27:00Z",
  "env": "prod",
  "source_service": "identity_service",
  "delivery_profile": {
    "channels": ["ZALO", "SMS"],
    "is_otp": true,
    "priority": "HIGH",
    "ttl_seconds": 300,
    "retry_count": 0
  },
  "payload": {
    "template_id": "tpl_auth_otp_v1",
    "language": "vi"
  },
  "secure": "eyJhbGciOiJFQ0RILUVTK0EyNTZLVyIsImVuYyI6IkEyNTZHQ00iLCJraWQiOiJub3RpZi1wcm9kLTIwMjYxMCIsImN0eSI6Im5vdGlmaWNhdGlvbi1zZWN1cmUrdjEifQ...."
}
```

Nội dung `secure` sau khi giải mã (JSON):

```json
{
  "recipient": { "phone_number": "+84901234567" },
  "parameters": { "otp_code": "123456", "expiry_time": "5 phut" },
  "event_id": "evt_01JB...",
  "exp": 1792765620
}
```

Header JWE:

| Trường | Giá trị | Ghi chú |
|---|---|---|
| `alg` | `ECDH-ES+A256KW` | |
| `enc` | `A256GCM` | |
| `kid` | ví dụ `notif-prod-202610` | Chọn private key khi xoay khoá |
| `cty` | `notification-secure+v1` | Phiên bản cấu trúc bên trong |

Quy tắc:

- **`event_id` lặp lại bên trong `secure`.** Notification so khớp với `event_id` bên ngoài. Lệch thì từ chối, để chống việc ghép `secure` của lệnh này vào lệnh khác.
- **`exp` bên trong** bằng `timestamp + ttl_seconds`. Quá hạn thì bỏ lệnh và không gửi SMS cũ.
- **Bỏ `title` và `body` có chứa mã OTP.** Notification dựng nội dung từ `template_id` và `parameters` sau khi giải mã. Nếu buộc phải gửi `body`, nó phải nằm trong `secure`.
- **`user_id` và `device_tokens`** (nếu có) cũng nằm trong `secure`.

## 4. Quản lý khoá

| Việc | Cách làm |
|---|---|
| Sinh khoá | Notification sinh cặp EC P-256 trong Vault (transit hoặc KV). Mỗi môi trường một cặp riêng |
| Phân phối public key | Notification công bố JWKS nội bộ, ví dụ `GET /internal/v1/notification/jwks.json` qua mTLS. Bên gửi cache 10 phút. Phương án tạm: public key đặt trong cấu hình hoặc Vault của bên gửi |
| Chọn khoá khi mã hoá | Bên gửi dùng khoá có `use=enc` và trạng thái active trong JWKS. Nếu JWKS có nhiều khoá thì lấy khoá mới nhất |
| Xoay khoá | Định kỳ đề xuất 90 ngày, hoặc ngay khi nghi lộ. Đăng khoá mới vào JWKS, chờ hết thời gian cache, rồi bên gửi chuyển sang khoá mới. Notification giữ khoá cũ để giải mã ít nhất đến khi lệnh cuối cùng mã bằng khoá cũ hết hạn, cộng thời gian chờ retry và DLQ (đề xuất 24 giờ) |
| Lộ private key | Thu hồi ngay, xoay khoá. Lệnh cũ trên Kafka coi như đã lộ. OTP chỉ sống 5 phút, nên rủi ro chính còn lại là SĐT |

## 5. Hành vi khi lỗi

| Tình huống | Bên gửi | Notification |
|---|---|---|
| Không lấy được JWKS, cache rỗng | Không gửi lệnh, trả `IDN-5031` (fail-closed). Không gửi dạng rõ | |
| `kid` lạ | | Lệnh vào DLQ, phát cảnh báo |
| Giải mã lỗi, `event_id` lệch hoặc quá `exp` | | Bỏ lệnh, ghi metric, không log nội dung |
| Lệnh không có `secure` ở môi trường thật | | Từ chối, không gửi dạng rõ |

## 6. Phía identity-service

- `NotificationOtpSender` mã hoá `secure` bằng Nimbus (`ECDHEncrypter`) trước khi ghi outbox. Khi đó outbox và Kafka chỉ chứa bản mã.
- Thêm port `NotificationKeyPort` (lấy public key theo JWKS, có cache) ở `mfa/domain`. Adapter đặt ở `infrastructure`.
- Cấu hình mới: `identity.notification.jwks-uri`, hoặc `identity.notification.public-key-pem` cho môi trường test.
- Cờ chuyển tiếp `identity.notification.encrypt=true` (mặc định). Chỉ được tắt ở môi trường test, để không lỡ gửi dạng rõ ở môi trường thật.

## 7. Câu hỏi cho đội notification

1. Notification có chấp nhận nhận trường `secure` và dựng nội dung từ template không? Hay bắt buộc nhận `body` đã dựng sẵn?
2. Notification công bố JWKS qua endpoint nội bộ hay phân phối public key qua Vault?
3. Notification dùng ngôn ngữ và thư viện JOSE nào? Đã hỗ trợ `ECDH-ES+A256KW` chưa?
4. Lệnh lỗi có vào DLQ không, và DLQ được giữ bao lâu (để chốt thời gian giữ khoá cũ)?
5. Áp dụng chung định dạng `secure` cho email và push luôn từ đầu không? (Đề xuất là có.)
