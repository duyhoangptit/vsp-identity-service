# Rà soát phần còn thiếu của identity-service

> Ngày 2026-10-29. Đối chiếu `CLAUDE.md` phần B (mục 3.4 job, 8 API, 9 sự kiện, 10 phi chức năng) với mã đang chạy: `@RestController`, `@KafkaListener`, hằng số `Topics` được dùng, `TODO(...)` trong `src/main`, migration. Thay cho bản 2026-10-20 (Đợt 1–2 của bản đó đã xong). Trạng thái chi tiết từng phần đã làm: `CLAUDE.md` mục A.5. Cỡ việc (S dưới 1 ngày, M 1–3 ngày, L trên 3 ngày) là ước tính thô để xếp thứ tự.

## 1. Tóm tắt

| Nhóm | Đã có | Còn thiếu |
|---|---|---|
| 8.1 Công khai | `register`, `otp/send`, `otp/verify`, `login`, `mfa/verify`, `password/forgot`, `password/reset`, `refresh`, `logout`, `logout-all`, `social/nonce`, `social/{provider}/exchange`, `social/complete`, `partner-oidc/{channel}/authorize`, `/callback`, `/register`, `GET/DELETE /me/sessions`, `PUT /me/password`, `POST /me/identifiers` (+ `/otp`), `device-key/register/challenge`, `/register`, `/challenge`, `/login`, `GET/DELETE /me/devices`, JWKS | `social/{provider}/authorize` (web), `POST /me/federated/{provider}`, passkey (4), `step-up/verify` và `PUT /me/pin` (ví) |
| 8.2 Backoffice/quản trị | SSO `login`/`callback`/`exchange`/`backchannel-logout`, `step-up`, `GET/POST /admin/users`, gán/thu hồi vai trò, `role-matrix`, `simulate`, `role-assignments` (+ `approve`/`reject`), `disable`/`enable` | `GET/PUT /admin/policies`, `POST /admin/signing-keys/rotate` |
| 8.3 Nội bộ | `contacts`, `sessions/{sid}/revoke`, `tokens/introspect`, `authz-context` | `stepup/challenges`, `devices/{id}/binding` (đều giai đoạn ví) |
| Sự kiện phát | `user.registered`, `user.contact_changed`, `user.disabled`, `user.provisioned`, `user.erased`, `contacts.accessed`, `credential.changed`, `auth.login_succeeded`, `auth.login_failed`, `auth.token_reuse_detected`, `session.revoked`, `role.assigned`, `role.revoked`, `notification.otp.requested`, `device.bound`, `device.revoked` | `stepup.verified`/`stepup.failed` (chờ module `stepup`) |
| Sự kiện nghe | `passenger.pii.erased.v1`, `pos.shift.closed.v1` | Không còn (schema hai topic chưa chốt, mục 6) |
| Module | `account`, `auth`, `credential`, `device` (khoá thiết bị mobile; passkey chưa có), `federation`, `mfa`, `policy`, `rbac`, `session`, `staffbroker`, `token` | `risk`, `stepup` (thư mục rỗng) |

Phần còn lại chủ yếu là **Đợt 3 (trước go-live)**: hạ tầng bảo mật, vận hành, policy engine và job.

## 2. Chặn go-live (Đợt 3)

| # | Việc | Hiện trạng trong mã | Cỡ |
|---|---|---|---|
| G1 | **Tách ba deployment** `identity-auth` / `identity-token` / `identity-admin` (mục 3.1) | Mọi controller, consumer, job chạy chung một ứng dụng (`TODO(deployment-profile)` ở `IdentityBeans`). Làm sớm để controller mới gắn đúng profile | M |
| G2 | **Khoá ký qua Vault** + vòng đời `PENDING`/`ACTIVE`/`VERIFY_ONLY`/`RETIRED` (mục 5.4), `POST /admin/signing-keys/rotate`, job `identity_signing_key_rotate` | `LocalSigningKeyProvider` sinh khoá lúc khởi động (`TODO(vault)`) | L |
| G3 | **Secret IdP từ Vault** theo `idp_config.client_secret_ref` (authentik, đối tác) | Đọc từ properties (`TODO(vault)` ở `NimbusOidcClient`, `IdentityProperties`, `IdentityBeans`) | S–M |
| G4 | **Xoay khoá PII** (DEK theo bảng, KEK ở Vault/KMS) | `AesGcmPiiCipher` một khoá, không có phiên bản (`TODO(kms)`) | M |
| G5 | **mTLS** | Đã trích CN từ chứng chỉ client trong `IdentitySecurityConfig`, nhưng chưa bật TLS `client-auth` + truststore ở môi trường thật; chiều identity gọi passenger chưa mTLS (`TODO(mtls)`); danh sách caller của `introspect`, `authz-context`, `sessions/revoke` đang rỗng | M |
| G6 | **Bật lại kiểm consent với danh mục passenger** | `identity.passenger.consent-check=false` (`TODO(consent-catalog)`); cần passenger cài `GET /internal/v1/consent-purposes` | S (phía identity) |
| G7 | **Policy YAML theo tenant** (`tenant_policy`, mục 6) + `GET/PUT /admin/policies` | Cố định trong code: `RealmSessionPolicyAdapter`, `PendingMfaLockJob`, `StaffBrokerService`, `PartnerLoginService`, `AdminPermissionGuard`, `TenantQueryService` (6 chỗ `TODO(policy-engine)`); policy MFA cố định trong `AuthService` | L |
| G8 | **Metric** mục 10.4 | Chỉ có metric outbox. Thiếu `identity_login_total`, `identity_login_duration_seconds`, `identity_hash_queue_depth`, `identity_refresh_reuse_total`, `identity_otp_sent_total`, `identity_denylist_hit_total`, `identity_redis_unavailable_total`, số hàng outbox tồn | M |
| G9 | **Cảnh báo** mục 10.4 | Chưa có: login thất bại đột biến, reuse token, hàng đợi băm đầy, Redis down, SMS pumping, đột biến gọi `/contacts`, DLT có message, outbox `DEAD`. Thiếu công cụ đẩy lại hàng `DEAD` | M |
| G10 | **Kiểm mật khẩu bị lộ** (`checkBreached`) | `TODO(breached)` ở `CredentialService` | M |
| G11 | **CloudEvents** cho sự kiện (T4) | JSON thô; đề xuất *binary content mode* ở `OutboxRelay` | S |
| G12 | **`Idempotency-Key`** cho `register`, thêm định danh (mục 3.3, 8) | Chưa xử lý header | M |
| G13 | Benchmark Argon2id trên phần cứng thật, test tải login burst 3–5 lần đỉnh, pentest | Chưa làm | L |

## 3. Job (mục 3.4)

| Job | Trạng thái |
|---|---|
| `identity_mfa_deadline_lock` | **Có** (`PendingMfaLockJob`, chạy trong service; cần chuyển sang job-service vì nhiều pod có thể phát trùng `role.revoked`, `TODO(job-service)`) |
| `identity_disable_inactive` (90 ngày, BR-242) | Thiếu |
| `identity_recertify_reminder` (6 tháng) | Thiếu |
| `identity_expire_role_request` | Thiếu |
| `identity_session_purge` (xoá phiên 90 ngày, ẩn danh IP/user_agent sau 12 tháng) | Thiếu |
| `identity_staff_reconcile` (đối chiếu authentik) | Thiếu |
| `identity_signing_key_rotate` | Thiếu (đi cùng G2) |

Relay outbox cũng đang chạy trong service (`TODO(job-service)` ở `OutboxRelay`).

## 4. Phần dở dang của tính năng đã có

| Tính năng | Còn thiếu |
|---|---|
| Google/Apple | Luồng web chuyển hướng `GET /auth/social/{provider}/authorize` (`TODO(social-web)`; Apple cần `client_secret` JWT); gỡ liên kết `POST /me/federated/{provider}`; lưu email từ IdP; xử lý thông báo thu hồi server-to-server của Apple |
| Đổi SĐT/email | Báo cho SĐT/email cũ (`TODO(contact-alert)`); xoá định danh; mẫu email OTP |
| Webview đối tác | Scope theo `partnerChannels` của policy (G7); giới hạn số đối tác đang bật; thời hạn phiên riêng (đang 30 ngày) |
| MFA đăng nhập | Trigger `GEO_VELOCITY`, `SENSITIVE_ACTION` (cần `risk`, `stepup`); TOTP, email, passkey làm yếu tố thứ hai; mã khôi phục |
| Step-up nhân viên | Thu hồi refresh token cũ khi `exchange` cấp cặp mới cho cùng phiên; hạn 10 phút đọc từ policy |
| Admin | Lọc danh bạ theo trạng thái/vai trò; sửa/xoá tài khoản tạo trước; audit việc xem tên nhân viên; seed `staff_group_role_mapping` (chờ tên group authentik); màn xem vai trò chờ MFA |
| API nội bộ | Danh tính người gọi trong `identity.session.revoked.v1` (`TODO(audit)`); rate limit `introspect`, `authz-context` |
| Xoá dữ liệu (NĐ13) | Xoá `mfa_factor`, `mfa_recovery_code` khi các module đó ghi dữ liệu; xoá `credential_pin` (`TODO(pin)`). `user_device`, `credential_key` đã xoá |
| Phiên | Ghi `auth_session.user_device_id` cho cách đăng nhập khác ngoài khoá thiết bị (cần client gửi `platform`; phục vụ trigger `NEW_DEVICE`); `closeOnShiftClose` đọc từ policy |
| Khoá thiết bị | Attestation App Attest/Play Integrity để nâng `acr=3` (`TODO(attestation)`); `deviceBinding` của ví |
| Denylist | `jti` chưa có (Task 3 tuỳ chọn trong `docs/superpowers/plans/2026-10-20-token-claims-va-denylist.md`; Task 1–2 đã làm) |
| Redis | `refresh_rotate.lua` dùng khoá khác slot: chỉ chạy Redis đơn/sentinel, không chạy cluster |
| Đăng nhập mật khẩu | Web nhận token trong body; chuyển refresh token sang cookie `HttpOnly` khi làm web |

## 5. Chưa làm theo phân kỳ (Đợt 4)

| Phase | Nội dung | Phụ thuộc |
|---|---|---|
| 2 | Passkey (`passkey/register/options`, `/verify`, `login/options`, `/verify`; `credential_key.key_kind = WEBAUTHN`, `user_device.platform = WEB`). Device key mobile đã xong (CLAUDE.md A.5 "Khoá thiết bị") | `webauthn4j` |
| 2 | Facebook, VNeID, TOTP, mã khôi phục, OTP qua Zalo ZNS (chỉ sửa `identity.otp.phone-channels`) | D-3, tài liệu VNeID |
| 2–3 | Module `risk`: gom rate limit, khoá luỹ tiến, captcha theo tín hiệu, tín hiệu thiết bị/địa lý | |
| 4 (ví) | `step-up/verify`, `PUT /me/pin`, `/internal/v1/stepup/challenges`, `/internal/v1/users/{id}/devices/{deviceId}/binding`, sự kiện `stepup.*`, migration `identity-schema-wallet-ready.sql` | D-9; internal JWT D-2 trước khi bật |

## 6. Chờ đội khác

| Đội | Việc |
|---|---|
| notification (BC-17) | Xác nhận topic gộp `notification.otp.requested.v1` và schema; mã hoá JWE `recipient`/`parameters` (`docs/proposals/notification-otp-jwe-encryption.md`); `template_id`, `source_service`; `trace_id` lấy từ `X-Correlation-Id` (`TODO(notification-trace)`); phản hồi lỗi giao tin |
| passenger (BC-08) | Schema `passenger.pii.erased.v1` (`TODO(contract)`); cài `GET /internal/v1/consent-purposes` (`docs/passenger/consent-purposes-contract.md`) |
| pos (BC-10) | Schema `pos.shift.closed.v1`: ca nhiều nhân viên gửi mảng hay mỗi người một sự kiện (`TODO(contract)`) |
| Platform | Hai migration `platform` mới (`V202610232200`, `V202610232250`); khi có `platform-*` thì thay lớp tương đương trong `shared` |
| Hạ tầng | Vault (D-6), Redis Identity riêng (D-5), truststore/chứng chỉ service cho mTLS |
| audit (BC-21) | Xác nhận consume topic `identity.*` |

## 7. Thứ tự đề xuất

1. **G1** tách deployment profile: rẻ nếu làm sớm, tránh phải dời controller về sau.
2. **G2, G3, G4** Vault: khoá ký và xoay khoá, secret IdP, khoá PII.
3. **G5** mTLS và chốt danh sách caller từng endpoint nội bộ.
4. **G8, G9** metric và cảnh báo (cần trước test tải ở G13).
5. **G7** policy engine: gỡ cùng lúc các `TODO(policy-engine)` và phần phụ thuộc ở mục 4.
6. Job ở mục 3 (cùng việc chuyển sang job-service).
7. **G10, G11, G12**, rồi **G6** khi passenger sẵn sàng, cuối cùng **G13**.
8. Sau go-live: Đợt 4 (mục 5).

## 8. Quyết định và câu hỏi còn mở

| # | Nội dung | Trạng thái |
|---|---|---|
| 1 | Xác thực JWT (T1) | **Đã chốt (2026-10-20), đã làm:** spring-security ở vai trò resource server (mục 9) |
| 2 | mTLS cho `/internal/v1/*` (T2) | **Chốt một phần:** kiểm trong ứng dụng theo CN chứng chỉ client (`identity.internal.*-callers`). **Còn mở:** danh sách service được gọi từng endpoint, cấu hình TLS ở môi trường thật (G5) |
| 3 | Định dạng sự kiện (T4) | **Còn mở:** đề xuất CloudEvents *binary content mode* (G11). Không chặn passenger |
| 4 | Phase 1 gồm gì | **Đã chốt (2026-10-20), đã làm:** gồm cả mật khẩu và social (Google, Apple) theo SRS F-002 |
| 5 | Các câu D-2, D-3, D-5, D-6, D-7, D-9, D-12 | **Còn mở**, xem `CLAUDE.md` mục 11.2 |

## 9. Ghi chú cài đặt spring-security (đã áp dụng)

- `spring-boot-starter-security` + resource server; endpoint công khai khai báo `permitAll` tường minh, CSRF tắt cho API không cookie, phiên stateless.
- Hai realm phân giải decoder theo issuer (`TenantJwtDecoders`, dùng chung cho resource server và `introspect`); khoá công khai lấy trong tiến trình từ `SigningKeyProvider`.
- Validator: `aud = ticket-platform`, `exp`, denylist `sid` và mốc `uid` (`iat <= mốc` thì từ chối).
- Lớp `application` không import Spring; `sid`/`uid` truyền qua tham số.
- `/internal/v1/*` có chuỗi bảo mật riêng theo chứng chỉ client. Khi tách deployment (G1), gắn chuỗi bảo mật theo profile.
