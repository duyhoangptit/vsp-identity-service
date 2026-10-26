# Rà soát API còn thiếu của identity-service

> **Cập nhật 2026-10-23:** bản rà soát dưới đây chụp ngày 2026-10-20 và đã cũ. Đã làm thêm: T1 (spring-security), `/logout` theo JWT, `/logout-all`, `GET/DELETE /me/sessions`, `GET /internal/v1/users/{id}/contacts`, mật khẩu (`login`, `forgot/reset`, `PUT /me/password`), `mfa/verify` cùng device trust token, SSO nhân viên, controller `admin/*` (gán vai trò, bốn mắt, disable/enable), consumer `passenger.pii.erased.v1`, OTP qua Kafka, sửa relay outbox. Cập nhật 2026-10-25: đã có thêm API nội bộ (`sessions/{sid}/revoke`, `tokens/introspect`, `authz-context`), claim `roles`/`perms`/`attrs` cho nhân viên, consumer `pos.shift.closed.v1`, `POST /me/identifiers` (+ `contact_changed`). Cũng đã có giới hạn phiên (nhân viên 3, khách 5), idle 30 phút cho nhân viên và thu hồi vai trò group khi rời group. Đã có `PENDING_MFA` (kích hoạt khi đăng nhập MFA, khoá sau 7 ngày). Đã có `GET/POST /admin/users` (danh bạ và tạo trước nhân viên). Đã có step-up `USER_ADMIN`. Đã có đăng nhập Google/Apple trên app (id_token từ SDK; web chuyển hướng chưa làm). Đã có partner-oidc (webview đối tác, scope `booking:self`). Đợt 1–2 đã xong; tiếp theo là Đợt 3 (trước go-live). Trạng thái chi tiết theo từng phần: `CLAUDE.md` mục A.5.

> Ngày 2026-10-20. Đối chiếu `CLAUDE.md` mục 8 (API) và 9 (sự kiện) với mã đang chạy (`@RestController` và `@KafkaListener` trong `src/main`; sự kiện đã quan sát trong `platform.outbox`). Phân kỳ lấy từ mục 11.1. Ước lượng công sức (S dưới 1 ngày, M từ 1 đến 3 ngày, L trên 3 ngày) là **ước tính thô** để xếp thứ tự, chưa phải cam kết.

## 1. Tóm tắt

Đang có **6 endpoint** (5 ở `/api/v1/auth` + JWKS) trên tổng **49 endpoint** của thiết kế (28 công khai, 15 backoffice/quản trị, 6 nội bộ; đếm theo từng cặp phương thức và đường dẫn ở mục 8), và **0 consumer Kafka**. Toàn bộ phần đã làm là luồng khách hàng bằng SĐT + OTP. Chưa có: mật khẩu, social, SSO nhân viên, quản trị, API nội bộ, và cả cơ chế xác thực người gọi cho các endpoint cần đăng nhập.

| Nhóm (CLAUDE.md) | Đã có | Còn thiếu |
|---|---|---|
| 8.1 Công khai | `register`, `otp/send`, `otp/verify`, `refresh`, `logout` (tạm), JWKS | 22 endpoint |
| 8.2 Backoffice/quản trị | 0 | 15 endpoint |
| 8.3 Nội bộ | 0 | 6 endpoint |
| Sự kiện phát | `user.registered`, `auth.login_succeeded`, `auth.token_reuse_detected`, `session.revoked`, `role.assigned`, `role.revoked` | 3 topic đã khai báo nhưng không phát hoặc chưa có (`login_failed`, `user.disabled`, `contact_changed`), cộng nhóm `device.*`, `credential.changed`, `stepup.*` |
| Sự kiện nghe | 0 | `passenger.pii.erased.v1`, `pos.shift.closed.v1` |

## 2. Tiền đề chung (chặn nhiều endpoint)

| # | Việc | Vì sao chặn | Ghi chú |
|---|---|---|---|
| T1 | **Xác thực người gọi bằng JWT** cho `/me/*`, `/logout`, `/logout-all`, `/backoffice/*`, `/admin/*` | Hiện không có filter nào. `/logout` nhận `sid` từ header `X-Session-Id` không xác thực (ai biết sid và refresh token đều thu hồi được); mọi `/me/*` cần biết "ai đang gọi" | Dự án cố ý không dùng spring-security; dùng Nimbus + chính JWKS của mình, kiểm `exp`, `iss`, `aud`, denylist `sid` và mốc `uid`. Cần quyết định kiểu middleware (Filter/Interceptor) |
| T2 | **Xác thực dịch vụ gọi `/internal/v1/*`** (mTLS theo danh tính service) | Contacts, introspect, revoke là bề mặt nhạy cảm; cần biết caller là `passenger`/`pos`/gateway | Làm ở hạ tầng (Nginx/mesh) hay trong ứng dụng cần chốt; mTLS tới passenger (chiều ngược lại) cũng đang là TODO ở `IdentityBeans` |
| T3 | **Tách ba deployment** (`identity-auth`, `identity-token`, `identity-admin`, mục 3.1) | Endpoint admin/backoffice không được lộ cùng pod với login | Cần quy ước gắn controller vào profile trước khi viết thêm controller |
| T4 | **Định dạng sự kiện** | Thiết kế ghi CloudEvents; hiện là JSON thô | Chốt trước khi passenger/audit cố định schema |
| T5 | Nhà cung cấp SMS, Vault cho khoá ký | OTP thật và khoá ký thật; hiện `LoggingOtpSender` và `LocalSigningKeyProvider` | D-3, D-6 trong mục 11.2 |

## 3. API công khai (mục 8.1)

| Endpoint | Trạng thái | Phase | Phụ thuộc / ghi chú | Cỡ |
|---|---|---|---|---|
| `POST /auth/register` | **Có** | 1 | Nhận `otp` hoặc `registrationTicket`; kiểm consent với passenger | |
| `POST /auth/otp/send`, `/otp/verify` | **Có** | 1 | `/otp/verify` chỉ đăng nhập; SĐT lạ trả `IDN-4042` + ticket. Phần "xác thực định danh khác" (đổi SĐT/email) chưa có | |
| `POST /auth/refresh` | **Có** | 1 | | |
| `GET /t/{tenant}/.well-known/jwks.json` | **Có** | 1 | Khoá cục bộ, chưa Vault/vòng đời | |
| `POST /auth/logout` | **Có, chưa an toàn** | 1 | Sửa theo T1: lấy `sid` từ token, kiểm refresh token thuộc sid đó | S |
| `POST /auth/logout-all` | Thiếu | 1 | T1; dùng `SessionApi.revokeAll` (đã có, đã đặt mốc `uid`) | S |
| `GET /me/sessions`, `DELETE /me/sessions/{sid}` | Thiếu | 1 | T1; cần `SessionApi.listActive(userId)` (repo đã có `findActiveByUser`); chỉ xoá phiên của chính mình | S–M |
| `POST /auth/login` (mật khẩu) | Thiếu | 1 | Module `credential` (Argon2id trên bulkhead riêng, kiểm mật khẩu bị lộ, rehash, khoá `IDN-4231`); phát `login_failed` | L |
| `POST /auth/password/forgot`, `/reset` | Thiếu | 1 | Cần `credential`; OTP purpose `RECOVERY` đã có enum | M |
| `PUT /me/password` | Thiếu | 1 | `credential` + step-up MFA; phát `credential.changed`; thu hồi phiên khác | M |
| `POST /auth/mfa/verify` | Thiếu | 1 | Quyết định MFA theo rủi ro (`risk`, thiết bị mới); trạng thái chờ MFA `idn:mfa:{token}` | M–L |
| `GET /auth/social/{provider}/authorize`, `POST /social/{provider}/exchange` | Thiếu | 1 (Google, Apple); 2 (Facebook, VNeID) | Module `federation`; quy tắc liên kết 7.5; SĐT bắt buộc xác thực trước khi giữ chỗ | L |
| `POST /auth/partner-oidc/{channelCode}/callback` | Thiếu | 1 | Chỉ cấp scope `booking:self`; cần claim `scope` trong token | M |
| `POST /me/identifiers` | Thiếu | 1 | Thêm/đổi SĐT, email; phát `contact_changed` | M |
| `POST /me/federated/{provider}` | Thiếu | 1–2 | `federation` + step-up | M |
| `POST /auth/passkey/register/*`, `/login/*` (4 endpoint) | Thiếu | 2 | `device` + `webauthn4j`, bảng `credential_key` | L |
| `POST /auth/device-key/register`, `/challenge`, `/login` | Thiếu | 2 | `device`; challenge `idn:chal:{id}` | L |
| `POST /auth/step-up/verify`, `PUT /me/pin` | Thiếu | 4 (ví) | Chỉ làm khi ví được duyệt (D-9); migration `identity-schema-wallet-ready.sql` | L |

## 4. Backoffice và quản trị (mục 8.2)

Toàn bộ chưa có. Mã hiện có chỉ là lớp dịch vụ `RbacApi` (gán/thu hồi vai trò, bốn mắt) chưa có controller, và module `staffbroker` còn rỗng. Tất cả cần T1 và T3.

| Endpoint | Phase | Ghi chú | Cỡ |
|---|---|---|---|
| `GET /backoffice/v1/auth/sso/login`, `/sso/callback` | 1 | `staffbroker`: OIDC với authentik, PKCE, kiểm `amr` có `mfa`, JIT tạo `user_account` + `staff_profile`, ánh xạ group → vai trò (vai trò nhạy cảm không tự cấp) | L |
| `POST /backoffice/v1/auth/step-up` | 1–2 | Xác thực lại cho thao tác nhạy cảm (`maxAge 10m`) | M |
| `GET`, `POST /admin/users` | 1 | Tìm kiếm, tạo trước; cần `AccountApi` tìm theo blind index | M |
| `PUT /admin/users/{id}/roles` | 1 | Controller cho `RbacApi.assign` (đã có); `IDN-4221` thiếu phạm vi | S–M |
| `POST /admin/users/{id}/disable`, `/enable` | 1 | **Chưa có use case** trong `AccountApi`; vô hiệu phải thu hồi phiên ≤ 60 giây (đã có `revokeAll`) và phát `user.disabled` (topic khai báo, chưa dùng) | M |
| `GET /admin/role-matrix`, `POST /admin/users/{id}/simulate` | 1–2 | Truy vấn `role_permission`; mô phỏng ABAC | M |
| `POST /admin/role-assignments/{id}/approve`, `/reject` | 1 | Bốn mắt; logic có trong `RbacService`/`RoleAssignmentRequest`, thiếu controller và trạng thái `PENDING_MFA` | M |
| `GET`, `PUT /admin/policies` | 2–3 | Policy YAML theo version (`tenant_policy`); hiện chỉ có cấu hình tĩnh | L |
| `POST /admin/signing-keys/rotate` | trước go-live | Cần Vault và vòng đời PENDING/ACTIVE/VERIFY_ONLY/RETIRED; job `identity_signing_key_rotate` | L |

## 5. API nội bộ (mục 8.3), cần T2

| Endpoint | Ai gọi | Phase | Ghi chú | Cỡ |
|---|---|---|---|---|
| `GET /internal/v1/users/{id}/contacts` | **passenger** (ĐÃ LÀM) | 1 | **Chặn luồng đăng ký phía passenger** (`docs/passenger/passenger-service-brief.md`). Thêm `AccountApi.contacts(userId)` giải mã SĐT/email, giới hạn tốc độ, audit mỗi lần gọi, cảnh báo đột biến | M |
| `POST /internal/v1/sessions/{sid}/revoke` | fraud, vận hành | 1 | Mỏng trên `SessionApi.revoke` | S |
| `POST /internal/v1/tokens/introspect` | gateway (dự phòng) | 1–2 | Kiểm chữ ký, `exp`, denylist `sid`/`uid` | S–M |
| `GET /internal/v1/users/{id}/authz-context` | các BC | 1 | Vai trò, permission, phạm vi hiện hành từ `rbac` | S–M |
| `POST /internal/v1/stepup/challenges` | payment/ví | 4 | Chỉ khi làm ví | M |
| `GET /internal/v1/users/{id}/devices/{deviceId}/binding` | ví | 4 | Cần module `device` | M |

## 6. Sự kiện

| Hướng | Topic | Trạng thái | Việc cần làm |
|---|---|---|---|
| Phát | `identity.user.registered.v1`, `identity.auth.login_succeeded.v1`, `identity.auth.token_reuse_detected.v1`, `identity.session.revoked.v1`, `identity.role.assigned.v1`, `identity.role.revoked.v1` | Có | |
| Phát | `identity.auth.login_failed.v1` | Khai báo `Topics`, **không phát** | Phát khi OTP/mật khẩu sai (chống dò, audit); chú ý không lộ PII |
| Phát | `identity.user.disabled.v1` | Khai báo, **không phát** | Cùng với use case disable |
| Phát | `identity.user.contact_changed.v1` | Chưa có | Cùng `POST /me/identifiers` |
| Phát | `identity.credential.changed.v1`, `identity.device.*`, `identity.stepup.*` | Chưa có | Theo từng module |
| Nghe | `passenger.pii.erased.v1` | **Chưa có consumer** | `identity-admin`: ẩn danh định danh, xoá credential/khoá thiết bị, thu hồi mọi phiên, không xoá dòng `user_account`; cần `AccountApi.anonymize`; idempotent | M |
| Nghe | `pos.shift.closed.v1` | Chưa có consumer | Thu hồi phiên POS của ca (BR-101); cần BC-10 phát sự kiện và `closeOnShiftClose: [POS]` | M |

## 7. Thứ tự đề xuất

**Đợt 1 – đóng lỗ hổng và mở đường cho passenger (nhỏ, giá trị cao)**
1. T1 (xác thực JWT) → sửa `/logout`, thêm `/logout-all`, `/me/sessions` (3–4 endpoint, đều dựa trên `SessionApi` đã có).
2. `GET /internal/v1/users/{id}/contacts` (+ T2) để passenger sinh project và chạy được luồng đăng ký.
3. Consumer `passenger.pii.erased.v1` (đóng vòng NĐ13).
4. API nội bộ nhỏ: `sessions/{sid}/revoke`, `tokens/introspect`, `authz-context`.

**Đợt 2 – MVP Phase 1 theo SRS**
5. Mật khẩu: `login`, `forgot/reset`, `PUT /me/password` (+ `credential`, bulkhead Argon2id), phát `login_failed`, `credential.changed`.
6. Nhân viên: SSO authentik + controller `admin/*` trên `RbacApi` + disable/enable (+ `user.disabled`) + consumer `pos.shift.closed.v1`.
7. Social Google/Apple, partner-oidc, `mfa/verify`, `me/identifiers` (+ `contact_changed`).

**Đợt 3 – trước go-live**
8. Vault + `signing-keys/rotate`, nhà cung cấp SMS, mTLS hai chiều, ba deployment, integration test thật (Testcontainers), metric Micrometer.

**Đợt 4 – sau MVP**
9. Passkey, device-key, TOTP/recovery, Facebook/VNeID, policies admin; rồi nhóm ví (`step-up`, `pin`, `stepup/challenges`, `devices/.../binding`) nếu D-9 được duyệt.

## 8. Quyết định và câu hỏi còn mở

| # | Nội dung | Trạng thái |
|---|---|---|
| 1 | Xác thực JWT (T1) | **Đã chốt (2026-10-20): dùng spring-security** ở vai trò resource server. Hệ quả ở mục 9 |
| 2 | mTLS cho `/internal/v1/*` (T2): kiểm ở hạ tầng hay trong ứng dụng; danh sách service được phép gọi từng endpoint | **Còn mở** |
| 3 | Định dạng sự kiện (T4) | **Còn mở**: đề xuất CloudEvents *binary content mode* (thuộc tính ở header Kafka, giá trị giữ JSON như hiện tại, không phá consumer), cỡ S ở `OutboxRelay`. Không chặn passenger |
| 4 | Phase 1 gồm gì | **Đã chốt (2026-10-20): Phase 1 gồm cả mật khẩu và social** (Google, Apple), theo SRS F-002. Giữ nguyên Đợt 2 ở mục 7 |

## 9. Hệ quả của việc dùng spring-security

- Thêm `spring-boot-starter-security` (và resource server) vào `pom.xml`; sửa chú thích hiện tại ở `pom.xml` ("Không dùng spring-security") và cập nhật `CLAUDE.md`. Dự án đã có sẵn `spring-security-crypto` (Argon2).
- Spring Security **khoá toàn bộ endpoint theo mặc định**: phải khai báo tường minh `permitAll` cho `/api/v1/auth/{register,otp/*,refresh}`, JWKS, actuator health và OpenAPI (profile local), tắt CSRF cho API không cookie, phiên stateless. Quên một đường dẫn là endpoint công khai bị 401.
- Hai realm có `iss` khác nhau (`ticket-customer`, `ticket-staff`) và khoá riêng, nên dùng bộ phân giải theo issuer (`JwtIssuerAuthenticationManagerResolver`) thay vì một decoder duy nhất. Khoá công khai lấy trực tiếp từ `SigningKeyProvider` trong tiến trình, không gọi HTTP tới chính JWKS của mình.
- Thêm validator cho token: `aud = ticket-platform`, `exp`, và **denylist `sid` cùng mốc `uid`** (`iat <= mốc` thì từ chối) để `/logout`, `/me/*`, `admin/*` không chấp nhận token đã thu hồi.
- Vị trí mã: cấu hình và validator ở `infrastructure/web`; lớp `application` vẫn không import Spring, nên `logout` nhận `sid` qua tham số thay vì đọc `SecurityContext`. ArchUnit hiện tại không cần đổi.
- `/internal/v1/*` dùng cấu hình bảo mật riêng (mTLS, câu 2) tách khỏi chuỗi JWT; cần quyết định câu 2 trước khi viết các endpoint nội bộ.
- Ba deployment (`identity-auth/token/admin`): chuỗi bảo mật của admin/backoffice dùng bộ issuer `ticket-staff`, khách dùng `ticket-customer`; gắn theo profile khi tách deployment.
