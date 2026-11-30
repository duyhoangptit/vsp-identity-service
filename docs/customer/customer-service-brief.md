# passenger-service (BC-08): phần tích hợp với identity-service

> **Đổi tên:** BC-08 passenger nay là **customer-service** (`vsp-customer-service`): topic `customer.*` (vd `customer.pii.erased.v1`), CN mTLS `customer`, cấu hình identity `identity.customer.*`. Nội dung bên dưới giữ nguyên tên cũ cho đúng bối cảnh lúc viết.

> Tài liệu này là đầu vào để sinh project passenger sau khi identity-service hoàn thành. Nó chỉ mô tả **phần passenger phải làm để khớp với Identity** (nguồn: `CLAUDE.md` mục 2, 9 và mã đang chạy của identity-service). Nghiệp vụ nội bộ khác của passenger (danh bạ hành khách thường dùng, đơn hàng, giá theo năm sinh…) thuộc tài liệu baseline BC-08, không lặp lại ở đây.
>
> Ký hiệu: **[Identity có]** là phần đã cài ở identity-service và đã chạy thử; **[Identity thiếu]** là phần Identity còn nợ passenger (xem `docs/api-gap-analysis.md`).

## 1. Ranh giới trách nhiệm

| Dữ liệu | Chủ | Ghi chú |
|---|---|---|
| SĐT, email đăng nhập | Identity | Passenger **không** lưu bản gốc đồng bộ, chỉ lấy khi cần qua API nội bộ |
| Họ tên, ngày sinh (năm), CCCD/giấy tờ | **Passenger** | Họ tên `full_name_enc` + `full_name_search`; CCCD số mã hoá + blind index |
| Consent (danh mục và sổ cái) | **Passenger** | Danh mục `consent_purpose`, sổ cái `consent_record` chỉ ghi thêm |
| KYC | **Passenger** | `kyc_status` + `kyc_record`, thời hạn giữ riêng (xem baseline và `wallet-payment-readiness.md`) |
| `passenger.passenger.user_ref` | Passenger | Trỏ về `identity.user_account.id`; **được phép null** (khách vãng lai, hành khách không có tài khoản) |

Lý do và quy tắc đầy đủ: `CLAUDE.md` mục 2.1, 2.2.

## 2. Luồng đăng ký (passenger là bên nhận)

```mermaid
sequenceDiagram
    autonumber
    participant I as identity-service
    participant K as Kafka
    participant P as passenger
    I->>K: identity.user.registered.v1 (khong chua PII)
    K->>P: consume (idempotent theo userId)
    P->>I: GET /internal/v1/users/{userId}/contacts (mTLS)
    I-->>P: SDT, email (giai ma, mot lan)
    P->>P: tao passenger (user_ref = userId), ghi consent_record tu danh sach consents
    P->>K: passenger.registered.v1
```

Nếu passenger chậm hoặc lỗi, tài khoản Identity vẫn đăng nhập được; passenger tự retry (consumer idempotent theo `userId`).

## 3. Passenger phải tiêu thụ: `identity.user.registered.v1` [Identity có]

Topic `identity.user.registered.v1`, khoá phân vùng = `userId`. Giá trị Kafka là **JSON thô của payload** (chưa bọc CloudEvents; xem mục 8). Payload thật đã quan sát từ outbox:

```json
{
  "userId": "01a15985-2b3b-11c7-37ac-b58870dd19bb",
  "tenant": "ticket-customer",
  "channel": "APP",
  "deviceRef": null,
  "requestId": null,
  "primaryIdentifierType": "PHONE",
  "registeredAt": "2026-10-20T13:34:22.007399Z",
  "consents": [
    { "purposeCode": "TERMS_OF_SERVICE", "policyVersion": "v1", "acceptedAt": "2026-10-20T13:34:22.034058Z" },
    { "purposeCode": "PRIVACY_POLICY",   "policyVersion": "v1", "acceptedAt": "2026-10-20T13:34:22.034058Z" }
  ]
}
```

Quy tắc xử lý:
- **Idempotent theo `userId`:** nhận lại cùng sự kiện thì không tạo trùng hồ sơ hay trùng `consent_record` (Kafka at-least-once, outbox relay có thể gửi lại).
- Không có PII trong payload. Muốn SĐT/email thì gọi API nội bộ (mục 4).
- `consents[].acceptedAt` do **Identity (server) đặt**, không phải do client khai. Đã được Identity xác thực với danh mục của passenger: đủ mục bắt buộc, đúng `policyVersion` hiện hành, không trùng, không mã lạ. Passenger vẫn nên kiểm tra phòng thủ (mã lạ thì ghi lỗi + DLQ, không bỏ qua im lặng).
- Ghi vào `consent_record` mỗi phần tử một dòng: `decision = GRANTED`, `policy_version = policyVersion`, `channel_code = channel`, `recorded_at = acceptedAt`. `policy_hash` lấy từ bảng phiên bản văn bản của passenger theo `(purposeCode, policyVersion)`.
- `session_ref` **không có** trong sự kiện đăng ký (nó mang `requestId`, không mang `sid`, theo `CLAUDE.md` A.6). Để trống, hoặc tương quan qua `identity.auth.login_succeeded.v1` (có `sessionId`, `requestId`) nếu cần.
- Họ tên **không** đi qua Identity. Sau khi đăng ký, client gọi passenger trực tiếp (mục 5).

## 4. Passenger gọi Identity: `GET /internal/v1/users/{userId}/contacts` [Identity thiếu]

Chưa được cài ở identity-service. Hợp đồng theo `CLAUDE.md` mục 8.3 và 10.5:
- Chỉ nội bộ, **mTLS theo danh tính service**, chỉ cho phép danh tính `passenger` gọi.
- Trả SĐT (E.164) và email (nếu có) đã giải mã; giới hạn tốc độ; Identity ghi audit mỗi lần gọi và cảnh báo khi tăng đột biến (nguy cơ rút PII hàng loạt).
- Passenger chỉ gọi khi cần (tạo hồ sơ, xử lý `contact_changed`), **không cache lâu**, không log giá trị.
- Phản hồi dự kiến (chốt chi tiết khi Identity cài):

```json
{ "userId": "01a15985-...", "phone": "+84912345679", "email": null }
```

## 5. Passenger cung cấp

### 5.1 `GET /internal/v1/consent-purposes` — danh mục consent cho Identity

Identity gọi để kiểm consent lúc đăng ký. Hợp đồng đầy đủ, schema, lỗi, nghiệm thu, OpenAPI: **`docs/customer/consent-purposes-contract.md`**. Identity phía client đã sẵn sàng (cache 5 phút, dùng bản cũ tối đa 1 giờ, sau đó `/register` trả 503).

### 5.2 `PUT /api/v1/me/profile` — họ tên và hồ sơ cơ bản

Theo `CLAUDE.md` mục 2.3: họ tên nhập ở màn đăng ký không đi qua Identity; sau khi có access token, client gọi passenger. Passenger **xác thực bằng chính JWT do Identity cấp** (ES256, JWKS tại `GET /t/ticket-customer/.well-known/jwks.json` [Identity có], `aud = ticket-platform`, kiểm `exp`, `iss`). Gateway thường đã verify và chuyển `X-User-Id`; service tin header này trong mạng nội bộ có mTLS.

Claim cần dùng: `sub` (= `user_ref`), `sid`, `chn`, `acr`, `auth_time` (xem `CLAUDE.md` mục 5.1). Token **không** mang mức KYC; kiểm KYC ở nghiệp vụ khi thực hiện (vd hoàn tiền về ngân hàng).

## 6. Passenger phát ra mà Identity cần nghe

| Topic | Producer | Identity xử lý | Trạng thái Identity |
|---|---|---|---|
| `passenger.registered.v1` | passenger | Không (dành cho các BC khác) | n/a |
| `passenger.pii.erased.v1` | passenger | `identity-admin` ẩn danh định danh (`value_enc`, `value_hash` về NULL, `status = DELETED`), xoá credential, thu hồi mọi phiên; không `DELETE` dòng `user_account` | **Identity đã có consumer** trên topic `<env>.passenger.pii.erased.v1`. Identity chỉ đọc trường `userRef` (uuid = `passenger.user_ref`; null hoặc thiếu khi hành khách không có tài khoản thì bỏ qua). Đề xuất payload: `{"eventId", "passengerId", "userRef", "erasedAt"}`. Message không phải JSON hoặc `userRef` không phải uuid vào `<topic>.dlt`. Gửi lại nhiều lần an toàn (idempotent) |

Chiều xoá luôn bắt đầu từ passenger (nơi nhận yêu cầu theo NĐ13): xuất dữ liệu, xoá, rút đồng ý. Identity không bao giờ khởi xướng.

## 7. Passenger lắng nghe thêm

| Topic | Khi nào | Việc cần làm |
|---|---|---|
| `identity.user.contact_changed.v1` | Khách đổi SĐT/email | Gọi lại API contacts để cập nhật; payload `{userId, identifierType: PHONE|EMAIL, changedAt}`, **không** chứa giá trị mới. **Identity đã phát** (topic `<env>.identity.user.contact_changed.v1`) |
| `identity.auth.login_succeeded.v1` | Mỗi lần đăng nhập | Tuỳ chọn, thường dành cho audit/risk. Payload có `sessionId`, `userId`, `method`, `channel`, `at` |

## 8. Khác biệt cần thống nhất khi sinh project

1. **Định dạng sự kiện:** thiết kế ghi CloudEvents + JSON Schema, tương thích `BACKWARD`. Identity hiện gửi JSON thô của payload (topic, key = `userId`/aggregate id, không header CloudEvents). Chốt chung trước khi hai bên cố định schema; nếu chọn CloudEvents thì Identity cần đổi `OutboxRelay`.
2. **Ba điểm lệch baseline phía passenger** (`CLAUDE.md` mục 2.6): (a) consent cần bảng `consent_record` thay cho hai cột `consent_version`, `consent_at`; (b) ngày sinh phải mã hoá (DDL gốc để `date` thường); (c) mâu thuẫn BR-103 và EP-08-F-003 về lưu CCCD. Đề xuất DDL: `docs/proposals/passenger-consent-kyc-proposal.sql`.
3. **Phiên bản văn bản consent** (`policyVersion`, `policy_hash`) chưa có chỗ lưu trong DDL đề xuất; xem mục 4 của `consent-purposes-contract.md`.
4. **Giữ hồ sơ KYC nếu làm ví:** 5 năm theo Luật Phòng, chống rửa tiền 2022 (Điều 38), khác với 12 tháng xoá giấy tờ của baseline; vì vậy `kyc_record` có thời hạn giữ riêng.

## 9. Gợi ý cấu trúc project passenger (theo cùng chuẩn với identity-service)

Cùng quy ước `vn.hsr.ticket.passenger.<module>.<layer>` (`api`, `application`, `domain`, `infrastructure`), Java 21, Spring Boot 4.x, Flyway (`db/migration/passenger/`), outbox + Kafka, ArchUnit + Modulith. Module tối thiểu cho phần tích hợp này: `registration` (consumer `identity.user.registered.v1`), `consent` (danh mục + sổ cái + endpoint `consent-purposes`), `profile` (`PUT /api/v1/me/profile`), `erasure` (xử lý NĐ13, phát `passenger.pii.erased.v1`), `identityclient` (gọi API contacts qua mTLS). Test: dùng bản giả của Kafka/Identity giống `support/Fakes` của identity-service.

## 10. Checklist nghiệm thu tích hợp

- [ ] Nhận `identity.user.registered.v1` hai lần với cùng `userId`: chỉ một hồ sơ, không trùng `consent_record`.
- [ ] Mỗi phần tử `consents` thành đúng một dòng sổ cái với `GRANTED` và đúng `policy_version`.
- [ ] Gọi `contacts` không có chứng chỉ passenger thì bị từ chối (phía Identity khi đã cài).
- [ ] `GET /internal/v1/consent-purposes` đạt các mục nghiệm thu trong `consent-purposes-contract.md`.
- [ ] Sau `passenger.pii.erased.v1`, tài khoản Identity không còn đăng nhập được và mọi phiên bị thu hồi (phía Identity khi đã cài consumer).
- [ ] Không có SĐT/email/họ tên trong log và trong payload sự kiện.
