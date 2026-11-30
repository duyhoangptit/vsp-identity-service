# Hợp đồng: danh mục consent do passenger (BC-08) cung cấp

> **Đổi tên:** BC-08 passenger nay là **customer-service** (`vsp-customer-service`): topic `customer.*` (vd `customer.pii.erased.v1`), CN mTLS `customer`, cấu hình identity `identity.customer.*`. Nội dung bên dưới giữ nguyên tên cũ cho đúng bối cảnh lúc viết.

| | |
|---|---|
| Bên cung cấp | passenger (BC-08), chủ danh mục `consent_purpose` |
| Bên dùng | identity-service (BC-16), ở bước `POST /api/v1/auth/register` |
| Trạng thái | **Đề xuất, chưa được passenger xác nhận hay cài đặt** |
| Cài đặt phía Identity | `HttpConsentCatalog` + `CachingConsentCatalog` (đã có, đã test với mock); Identity sẵn sàng khi passenger cài xong |
| Căn cứ | `CLAUDE.md` mục 2.3 (luồng đăng ký), 9 (tích hợp); `docs/proposals/passenger-consent-kyc-proposal.sql` |

## 1. Vì sao cần

Khi khách đăng ký, Identity phải từ chối ngay (trước khi tạo tài khoản) nếu thiếu đồng ý bắt buộc, vì sau khi tài khoản có token thì không còn đường từ chối. Danh mục nằm ở passenger nên Identity hỏi passenger, không giữ bản sao riêng (một nguồn sự thật). Identity vẫn không ghi sổ cái consent; sổ cái `consent_record` là của passenger và được điền từ sự kiện `identity.user.registered.v1`.

## 2. Endpoint

```
GET /internal/v1/consent-purposes
```

- Chỉ nội bộ (`/internal/v1`, không ra Nginx), **mTLS theo danh tính service**. Chỉ cho phép danh tính `identity-service` gọi.
- Không tham số. Trả danh mục **áp dụng tại bước đăng ký tài khoản khách** (ví dụ điều khoản sử dụng, chính sách bảo mật, tiếp thị). Mục đích chỉ phát sinh sau này (eKYC, điều khoản ví) **không** được trả ở đây, vì Identity chấp nhận mọi mã có trong danh sách này lúc đăng ký.
- Không phân trang. Dự kiến dưới 20 phần tử (Identity từ chối request đăng ký có hơn 20 mục).

### Phản hồi 200

`Content-Type: application/json`, mảng JSON:

```json
[
  { "purposeCode": "TERMS_OF_SERVICE", "required": true,  "policyVersion": "2026-10-01" },
  { "purposeCode": "PRIVACY_POLICY",   "required": true,  "policyVersion": "2026-10-01" },
  { "purposeCode": "MARKETING",        "required": false, "policyVersion": "2026-06-15" }
]
```

| Trường | Kiểu | Ràng buộc | Ý nghĩa |
|---|---|---|---|
| `purposeCode` | string | `^[A-Z][A-Z0-9_]{0,63}$`, ổn định, không đổi tên | Mã mục đích; trùng `consent_purpose.purpose_code` |
| `required` | boolean | | `true`: bắt buộc phải đồng ý mới đăng ký được |
| `policyVersion` | string | không rỗng, tối đa 32 ký tự | Phiên bản văn bản **hiện hành** của mục đích đó |

Quy tắc:
- Chỉ trả mục đích `is_active = true`. Mỗi `purposeCode` xuất hiện đúng một lần.
- `policyVersion` luôn là bản hiện hành. Khi passenger phát hành văn bản mới, giá trị này đổi và Identity từ chối (`IDN-4223`) mọi request đăng ký còn gửi bản cũ, buộc client hiển thị lại văn bản mới. Vì vậy **không đổi `policyVersion` khi chưa sẵn sàng bắt client cập nhật**.
- Thứ tự không quan trọng.

### Lỗi

| Trạng thái | Khi nào | Identity xử lý |
|---|---|---|
| 401/403 | Danh tính mTLS không được phép | Coi như passenger không sẵn sàng |
| 5xx, timeout, JSON sai | Passenger lỗi | Dùng bản cache cũ tối đa 1 giờ; sau đó `/register` trả `503 IDN-5031` (fail-closed) |

Không có mã 404: danh mục rỗng nghĩa là trả `[]` (khi đó Identity không bắt consent nào).

## 3. Yêu cầu hiệu năng và cách Identity gọi

- Identity cache kết quả 5 phút, nên tải rất thấp (tối đa vài request mỗi phút mỗi pod). Mục tiêu p99 dưới 200 ms.
- Timeout phía Identity: kết nối 1 giây, đọc 2 giây. Không retry trong request đăng ký.
- Không có PII trong request hay phản hồi.

## 4. Khoảng trống cần passenger xử lý

DDL đề xuất `passenger.consent_purpose` (`docs/proposals/passenger-consent-kyc-proposal.sql`) có `purpose_code`, `name_vi`, `is_required`, `is_active` nhưng **chưa có phiên bản văn bản hiện hành**. Passenger cần một nơi giữ nó, ví dụ:

```sql
CREATE TABLE passenger.consent_policy_version (
    purpose_id     int          NOT NULL REFERENCES passenger.consent_purpose (id),
    version        varchar(32)  NOT NULL,
    content_hash   bytea        NOT NULL,      -- SHA-256 nội dung văn bản, làm bằng chứng (khớp consent_record.policy_hash)
    effective_from timestamptz  NOT NULL,
    is_current     boolean      NOT NULL DEFAULT false,
    CONSTRAINT pk_consent_policy_version PRIMARY KEY (purpose_id, version)
);
CREATE UNIQUE INDEX uq_consent_policy_version_current ON passenger.consent_policy_version (purpose_id) WHERE is_current;
```

Truy vấn cho endpoint: các `consent_purpose` có `is_active` join `consent_policy_version` với `is_current`. (Chỉ là gợi ý; passenger tự quyết lược đồ.)

Ngoài ra, `required` trong phản hồi nghĩa là "bắt buộc ở bước đăng ký", có thể khác `is_required` nếu passenger dùng cột đó cho ngữ cảnh khác.

## 5. Nghiệm thu (hai bên cùng chạy)

Phía passenger (contract test):
1. Gọi không có chứng chỉ mTLS hợp lệ thì bị từ chối.
2. Gọi bằng danh tính `identity-service` thì trả 200 và mảng đúng schema trên.
3. Mục đích bị vô hiệu không xuất hiện; đổi phiên bản hiện hành thì `policyVersion` đổi ngay ở lần gọi sau.

Phía Identity (đã có test với `MockRestServiceServer`, xem `HttpConsentCatalogTest`):
- Đọc đúng schema; lỗi 5xx hoặc JSON sai đều thành `503 IDN-5031`.

Chạy thử Identity với passenger thật hoặc stub: đặt `identity.passenger.base-url=https://<passenger-internal-host>` (cần SSL bundle cho mTLS, còn là TODO trong `IdentityBeans`). Với máy dev không có passenger, dùng `identity.passenger.consents` trong `application-local.yml`.

Stub mẫu (WireMock) để Identity chạy tích hợp trước khi passenger xong:

```json
{
  "request": { "method": "GET", "url": "/internal/v1/consent-purposes" },
  "response": { "status": 200, "headers": { "Content-Type": "application/json" },
    "jsonBody": [
      { "purposeCode": "TERMS_OF_SERVICE", "required": true, "policyVersion": "v1" },
      { "purposeCode": "PRIVACY_POLICY", "required": true, "policyVersion": "v1" } ] }
}
```

## 6. OpenAPI (để passenger sinh khung)

```yaml
openapi: 3.0.3
info: { title: passenger internal - consent purposes, version: "1" }
paths:
  /internal/v1/consent-purposes:
    get:
      operationId: listRegistrationConsentPurposes
      summary: Danh mục consent áp dụng tại bước đăng ký tài khoản khách
      responses:
        "200":
          description: Danh mục đang hoạt động
          content:
            application/json:
              schema:
                type: array
                items: { $ref: "#/components/schemas/ConsentPurpose" }
components:
  schemas:
    ConsentPurpose:
      type: object
      required: [purposeCode, required, policyVersion]
      properties:
        purposeCode: { type: string, pattern: "^[A-Z][A-Z0-9_]{0,63}$" }
        required: { type: boolean }
        policyVersion: { type: string, minLength: 1, maxLength: 32 }
```
