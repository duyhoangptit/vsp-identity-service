# CLAUDE.md — identity-service (BC-16), Ticket Platform

> Tệp này vừa là hướng dẫn phát triển vừa là tài liệu thiết kế đã chốt. Khi sinh code cho tính năng mới: đọc **phần A** (cách làm việc trong repo) rồi tra **phần B** (thiết kế) cho nghiệp vụ liên quan. Đổi thiết kế thì sửa phần B trong cùng commit. Tài liệu thô nằm ở `docs/`.

# PHẦN A. Hướng dẫn phát triển

## A.1 Công nghệ và cách chạy
- Java 21, Spring Boot 4.1 (xác nhận phiên bản khi build đầu tiên), Maven, PostgreSQL 16, Redis 7, Kafka.
- Chạy local: `docker compose up -d`, nạp `.env` (`set -a; source .env; set +a`; gồm `IDENTITY_PII_ENC_KEY`, `IDENTITY_PII_INDEX_KEY` là 32 byte base64, sinh bằng `openssl rand -base64 32`) rồi `mvn spring-boot:run -Dspring-boot.run.profiles=local`. Thiếu hai khoá PII thì service không khởi động. Khoá ký JWT local sinh lúc khởi động, chỉ dùng máy dev; muốn ký bằng Vault Transit xem dòng "Khoá ký" ở A.5.
- Test nhanh (surefire, không cần Docker): `mvn test`. Một lớp: `mvn test -Dtest=OtpLoginFlowTest`; một phương thức: `mvn test -Dtest=OtpLoginFlowTest#ten_phuong_thuc`. Test kiến trúc: `-Dtest=ArchitectureTest` / `ModulithTest` (gói `arch`). `*IntegrationTest` chạy ở failsafe (cần Docker) qua `mvn verify`.
- Không cấu hình lint/format riêng; ràng buộc cấu trúc do ArchUnit + Modulith kiểm.
- Log: `src/main/resources/logback-spring.xml` theo chuẩn `devops/standards` — profile `container` (Dockerfile bật bằng `SPRING_PROFILES_INCLUDE=container`) = JSON logstash qua `StructuredLogEncoder` của Spring Boot (không dùng logstash-logback-encoder) cho Alloy → Loki; không có `container` (IDE, test) = text. Test: `LogbackConfigTest`.
- Docker/CI/CD: `Dockerfile` build nhiều stage từ source (image layered, non-root, HEALTHCHECK `/actuator/health/readiness`, có `HealthProbesIntegrationTest`). `.github/workflows/ci.yml` (`mvn verify`) → `deploy.yml` (GHCR → SSH VPS → `deploy/prod/deploy.sh`, rollback khi không healthy); deploy local chỉ service này: `deploy/local/redeploy.sh`. Hướng dẫn: `deploy/prod/README.md`.
- Test: `mvn verify`. `support/Wiring.java` ghép sẵn use case với `Fakes` cho test luồng (`flow/`). Lớp `domain`/`application` không cần Spring nên test đơn vị chạy nhanh bằng bản giả trong `src/test/.../support/Fakes.java`.
- Nexus nội bộ: `platform-bom`/`platform-*` chưa có, các lớp tương đương nằm trong `shared`. Khi có, thay dần và xoá bản cục bộ.

## A.2 Cấu trúc gói (bắt buộc)
`com.vsp.identity.<module>.<layer>` với layer là `api`, `application`, `domain`, `infrastructure`.
- `api`: interface use case + DTO/command/payload công khai. Module khác chỉ được dùng gói này.
- `application`: cài đặt use case (`<Verb><Noun>Service`), không import Spring/JDBC/Redis/Nimbus.
- `domain`: aggregate, value object, repository interface và port (`...Port`). Không phụ thuộc framework.
- `infrastructure`: adapter (JDBC, Redis, Nimbus, web). Cài đặt port của domain. Controller và DTO web ở `infrastructure/web`.
- `shared/kernel` (mã lỗi, `Ulid`, `DomainException`, `Topics`) và `shared/port` (cổng dùng chung). Bean được ghép duy nhất ở `IdentityBeans` (gói gốc `com.vsp.identity`, để không tạo vòng phụ thuộc module).
- Lớp `application` không gắn annotation Spring; thêm use case mới = viết lớp + khai báo `@Bean` trong `IdentityBeans`.

## A.3 Quy ước
- Id là ULID/UUIDv7 sinh ở app qua `Ulid.next(Clock)`. Mọi thời gian lấy từ `Clock` được inject, không gọi `Instant.now()`.
- Lỗi nghiệp vụ ném `DomainException(IdentityError.X)`; thêm mã mới vào `IdentityError` (định dạng `IDN-<HTTP><SEQ>`) và bảng ở mục B.8.4. Thông điệp tiếng Việt, không chứa PII.
- Mọi ghi dữ liệu + sự kiện chạy trong `UnitOfWorkPort`; sự kiện phát qua `OutboxPort` (không gọi Kafka trực tiếp). Hằng số trong `Topics` là tên logic không có env; không tự ghép `<env>.` khi ghi outbox, relay làm việc này. Payload sự kiện không chứa SĐT/email/họ tên.
- PII (SĐT, email, tên nhân viên) chỉ lưu dạng mã hoá AES-GCM + blind index HMAC qua `PiiCipherPort`. Không log PII, OTP, token.
- Migration Flyway: `db/migration/identity/V<yyyyMMddHHmm>__identity_<mô_tả>.sql`; không sửa migration đã áp dụng. Bảng số ít snake_case, ràng buộc `pk_/fk_/uq_/ck_`.
- Tên test tiếng Việt không dấu snake_case (`otp_sai_nhieu_lan_bi_khoa`).
- Tên lớp: `...Port` (cổng), `...Service` (use case), `...Repository` (interface domain), `Jdbc...Repository`/`Redis...` (adapter), `...Command`/`...Query` (record đầu vào).

## A.4 Thêm một tính năng: quy trình
1. Tìm module sở hữu ở B.3.2 (bảng module) và bảng dữ liệu ở B.4.
2. Viết/đổi domain + port, rồi use case ở `application`, rồi `api`.
3. Viết adapter ở `infrastructure`, khai báo bean trong `IdentityBeans`.
4. Thêm migration nếu đổi schema, thêm test với `Fakes`, cập nhật B.8 (API) và B.9 (sự kiện) nếu đổi hợp đồng.
5. Chạy `mvn verify` (gồm ArchUnit + Modulith).

## A.5 Tình trạng cài đặt (cập nhật khi đổi)
| Phần | Trạng thái |
|---|---|
| Migration platform + identity (DDL đã kiểm trên PG16), seed 3 tenant | Có |
| `policy` (tenant), `account` (đăng ký bằng SĐT), `mfa` (OTP), `session`, `token` (JWT ES256, refresh xoay vòng, phát hiện tái sử dụng, grace 10s), `auth` (đăng nhập OTP, refresh, đăng xuất), `rbac` (gán vai trò, bốn mắt) | Có, lớp thuần Java đã biên dịch và chạy thử bằng harness |
| Adapter JDBC/Redis/Nimbus/Web, `IdentityBeans`, outbox + relay Kafka | Có. `mvn verify` chạy được (surefire + failsafe). `*IntegrationTest` (Testcontainers PG16) phủ relay outbox và toàn bộ migration trên DB sạch. Relay: gửi cả lô song song rồi chờ (tối đa 10s), lỗi một hàng không rollback hàng khác, thử lại chờ 10s x 2^n (trần 15 phút), quá 20 lần thì `DEAD` (log ERROR, cần xử lý tay); metric `identity_outbox_published_total`, `_failed_total`, `_dead_total`; `max.block.ms=5000`. Chưa có metric số hàng tồn và công cụ đẩy lại hàng `DEAD` |
| `credential` (mật khẩu, PIN), `stepup`, `federation` (social/VNeID), passkey WebAuthn (module `device`), `staffbroker` (SSO authentik), `risk`, endpoint admin/nội bộ | Chưa làm, thư mục module có sẵn |
| Policy engine | `PolicyApi` (`PolicyQueryService`): nạp dòng `tenant_policy` `ACTIVE` (YAML, đọc bằng SnakeYAML `SafeConstructor` ở `YamlPolicyParser`), cache 60 giây theo tenant. Trường thiếu lấy từ `TenantPolicy.defaults(realm)` (đúng giá trị mục 6), tenant chưa có policy cũng dùng mặc định. Dòng ACTIVE hỏng (sai cú pháp, sai kiểu, ngoài miền, trigger lạ, `sso.requireAmr` rỗng, scope đối tác rỗng) thì log ERROR và giữ bản đã nạp trước, chưa có thì mặc định. Đang đọc: `session.maxActivePerUser`/`idleTtl`/`absoluteTtl`, `mfa.triggers` (`NEW_DEVICE` ở đăng nhập mật khẩu), `stepUp.maxAge` (`AdminPermissionGuard`), `roles.mfaSetupDeadline` (`PendingMfaLockJob`), `sso.requireAmr`/`jitProvision` (tắt JIT thì chỉ nhân viên tạo trước đăng nhập được, còn lại `IDN-4031`), `password.enabled` (đăng nhập mật khẩu nhân viên; mặc định `false`, các khoá khác của khối `password` vẫn bỏ qua), `partnerChannels.<KÊNH>.scopes` (mặc định `booking:self`). Seed v1 hai realm: `V202611021000`. Quản trị, duyệt bốn mắt (`PolicyAdminService`, migration `V202611021200`): `GET /api/v1/admin/policies/{tenant}` (bản ACTIVE; chưa có thì `version: 0`, `yaml: null`), `GET .../versions` (mọi trạng thái, mới nhất trước, không kèm YAML), `GET .../versions/{v}`; `POST .../versions` `{yaml, expectedVersion}` (201) tạo bản `DRAFT` ghi `base_version` = bản ACTIVE lúc đề xuất: kiểm YAML bằng parser của engine (sai thì `IDN-4222` nêu trường, tối đa 64 KiB), `expectedVersion` khác bản ACTIVE hoặc tenant đã có bản chờ (chỉ mục `uq_tenant_policy_tenant_id_draft`, tối đa một) thì `IDN-4092`; `POST .../versions/{v}/approve`: người duyệt khác người đề xuất (`IDN-4031`; DB có `ck_tenant_policy_four_eyes`), bản ACTIVE phải còn là `base_version` (nếu không `IDN-4092`, từ chối rồi đề xuất lại), kiểm lại YAML, khoá ACTIVE trước rồi bản nháp (`FOR UPDATE`), chuyển bản cũ `ARCHIVED`, bản nháp `ACTIVE` (`decided_by_user_id`, `decided_at`, `effective_from`), phát `identity.policy.changed.v1`, xoá cache của instance (instance khác ≤ 60 giây); `POST .../versions/{v}/reject` (204, `REJECTED`; người đề xuất dùng để tự rút). Bản đã quyết không quyết lại (`IDN-4222`). Quay lại bản cũ = đề xuất lại YAML của bản đó. Một permission `identity.policy.manage` (migration `V202611021100`, cấp cho `SYSTEM_ADMIN`) cho cả đề xuất và duyệt; bốn mắt dựa trên hai người khác nhau. Đề xuất/duyệt/từ chối cần step-up (`auth_time`). Đổi trực tiếp bằng SQL vẫn được (vd lúc chỉ có một admin) nhưng không qua bốn mắt và không phát sự kiện. Còn thiếu: hết hạn bản chờ duyệt (đang chờ vô hạn), sự kiện cho đề xuất/từ chối (hiện chỉ lưu ở bảng), xem khác biệt (diff) giữa bản nháp và `base_version` (client tự so), các khoá còn lại của khối `password`, khối `lockout`/`otp`/`token`/`federation`/`lifecycle`/`pin`/`deviceBinding` (vẫn là hằng số hoặc cấu hình), `stepUp.maxAge` của realm khách (đổi định danh, gắn khoá thiết bị vẫn cố định 10 phút), `closeOnShiftClose` |
| Khoá ký | `identity.signing.provider`: `local` (mặc định, `LocalSigningKeyProvider` sinh lúc khởi động, mỗi pod một khoá, **chỉ máy dev**) hoặc `vault` (**bắt buộc ở môi trường thật**). Chế độ `vault`: khoá riêng ở Vault Transit, không rời Vault; mỗi realm một khoá `ecdsa-p256` tên `identity-jwt-<tenant>`, mỗi lần xoay là một phiên bản, `kid = <tên>-v<N>`, `signing_key.private_key_ref = vault-transit:<tên>:<N>`, `public_key_pem` là SPKI lấy từ Vault. Ký qua `transit/sign` (`marshaling_algorithm=jws`, chỉ định `key_version`) trên đường cấp token (`VaultTransitJwsSigner`; timeout kết nối 1s, đọc 2s; Vault lỗi thì login/refresh `IDN-5031`, token đang sống không ảnh hưởng). Đăng nhập Vault: `identity.vault.auth=token` (dev, `IDENTITY_VAULT_TOKEN`) hoặc `kubernetes` (service account token, đăng nhập lại ở 80% lease hoặc khi 403). `DatabaseSigningKeyProvider` đọc `signing_key` mỗi `identity.signing.refresh-seconds` (30) theo realm; DB lỗi thì giữ bản cũ. Vòng đời (`SigningKeyService`, job `SigningKeyRotationJob` mỗi phút, chỉ chạy khi `vault`): realm chưa có khoá thì tạo và dùng ngay; khoá ACTIVE quá `identity.signing.rotate-every-days` (90) hoặc admin xoay (`POST /api/v1/admin/signing-keys/rotate {tenant}`, 201, permission `identity.key.rotate`, step-up; `GET /api/v1/admin/signing-keys/{tenant}`) thì tạo PENDING (vào JWKS ngay, ký sau 10 phút + chu kỳ làm mới); đủ thời gian thì ACTIVE, khoá cũ VERIFY_ONLY, giữ 25 phút + chu kỳ làm mới rồi RETIRED. Mỗi realm tối đa một PENDING (migration `V202611021300`); gọi Vault ngoài transaction, chuyển trạng thái trong transaction có `FOR UPDATE`, chạy nhiều pod an toàn. Phát `identity.signing_key.created.v1`, `identity.signing_key.activated.v1`. Mount Transit riêng `identity-transit/` (`identity.vault.transit-mount`), policy `identity-signing` chỉ cấp `keys/+` (create, read, update), `keys/+/rotate`, `sign/+`; `config` (bật `exportable` là không tắt lại được), `trim`, `export`, `backup`, xoá khoá bị từ chối mặc định (đã kiểm trên Vault 1.17; không dùng glob `identity-jwt-*` vì `*` khớp cả `keys/<tên>/config`). Máy dev: `docker compose up -d vault`, `deploy/local/vault-init.sh` (bật `identity-transit`, policy `identity-signing`), chạy với `IDENTITY_SIGNING_PROVIDER=vault IDENTITY_VAULT_TOKEN=dev-root`; Vault dev mode mất khoá khi khởi động lại container thì `TRUNCATE identity.signing_key`. JWKS theo tenant, 404 nếu tenant lạ, `Cache-Control: max-age=600`. Còn thiếu: thu hồi khẩn khi lộ khoá (gỡ ngay khỏi JWKS, thu hồi mọi phiên), xoá phiên bản Transit đã RETIRED (`min_decryption_version`/trim), metric và cảnh báo khi job lỗi (job đã log ERROR kèm nguyên nhân theo realm), cấu hình Vault Kubernetes auth và policy ở môi trường thật, chuyển job sang job-service, các secret khác (PII, client secret OIDC, `TODO(vault)`) vẫn đọc từ biến môi trường |
| SMS / OTP | `identity.sms.provider=kafka` dùng `NotificationOtpSender`: ghi một lệnh `NOTIFICATION_REQUESTED` vào outbox, relay đẩy lên **một topic cho mọi kênh** `<env>.notification.otp.requested.v1`; kênh mong muốn nằm trong `delivery_profile.channels` theo thứ tự ưu tiên (`identity.otp.phone-channels`, mặc định `[SMS]`; `identity.otp.email-channels`, mặc định `[EMAIL]`), notification định tuyến, chọn mẫu theo kênh và chuyển kênh khi lỗi. Thêm kênh (vd Zalo `[ZALO, SMS]`) chỉ sửa cấu hình. `recipient` chỉ chứa đúng nơi nhận (`phone_number` hoặc `email`); `template_id` theo mục đích (`tpl_auth_otp_v1`), `parameters.purpose` cho biết `LOGIN`/`STEP_UP`/`RECOVERY`/`IDENTIFIER_CHANGE`; không gửi `title`/`body`. Mặc định `log` (`LoggingOtpSender`, chỉ local). `OtpService` lưu OTP vào Redis trước rồi mới giao lệnh, giao lệnh lỗi thì xoá bản ghi. Gửi bất đồng bộ nên API trả thành công khi lệnh đã vào outbox, chưa chắc tin đã tới. **TODO chờ hợp đồng:** đội notification xác nhận topic gộp và schema (thay cho `<env>.notification.otp.sms|email|push` họ đưa ban đầu), mã hoá `recipient`/`parameters` bằng JWE (đề xuất `docs/proposals/notification-otp-jwe-encryption.md`; hiện dạng rõ trong `platform.outbox` và Kafka, chấp nhận khi đang test), `template_id`, `source_service`, `trace_id` lấy từ `X-Correlation-Id`, phản hồi lỗi giao tin. Lệnh OTP là ngoại lệ có chủ đích của quy ước "payload không chứa SĐT" ở A.3 |
| `/logout` | Lấy `sid` từ access token (spring-security resource server) |
| Xoá dữ liệu (NĐ13) | Consumer `<env>.customer.pii.erased.v1` (`PiiErasedListener`, group `identity-service`) đọc `userRef` (null thì bỏ qua) và gọi `AccountErasureApi.erase`: trong một transaction ẩn danh định danh (`value_enc`/`value_hash` NULL, `DELETED`), xoá mật khẩu, liên kết IdP, xoá thật `credential_key` và `user_device` (tách `auth_session.user_device_id` trước vì FK `RESTRICT`), thu hồi mọi phiên (`ACCOUNT_DELETED`) kèm mốc `uid`, phát `identity.user.erased.v1`; idempotent. Error handler chung cho consumer: thử lại 1s→30s tối đa 2 phút rồi sang `<topic>.dlt`; message sai định dạng vào DLT ngay. Còn thiếu: chốt schema sự kiện với customer-service (`TODO(contract)`), xoá `mfa_factor` khi module đó ghi dữ liệu, device trust token ở Redis tự hết hạn (không xoá vì auth phụ thuộc account), tách consumer sang deployment `identity-admin`, cảnh báo khi DLT có message |
| Chốt ca POS | Consumer `<env>.pos.shift.closed.v1` (`PosShiftClosedListener`) đọc `staffUserId`, `closedAt` và gọi `SessionApi.revokeChannel`: thu hồi phiên kênh `POS` của nhân viên mở trước `closedAt` (lý do `SHIFT_CLOSED`); không đặt mốc `uid` nên phiên BO và phiên ca sau vẫn dùng được; gửi lại an toàn. Thiếu/sai trường thì vào DLT. Còn thiếu: chốt schema với BC-10 (`TODO(contract)`), đọc `closeOnShiftClose` từ policy (module policy chưa đọc khối này) |
| Đổi SĐT/email | `POST /api/v1/me/identifiers/otp {type: PHONE|EMAIL, value}` rồi `POST /api/v1/me/identifiers {type, value, otp}` (204). Cần token có `auth_time` trong 10 phút (nếu không `IDN-4034`); OTP purpose `IDENTIFIER_CHANGE` gửi tới giá trị mới (cùng topic `notification.otp.requested.v1`, kênh theo `identity.otp.*-channels`), gắn với cả người dùng và giá trị; tối đa 5 lần xin/giờ; giá trị của tài khoản khác `IDN-4091`, trùng giá trị hiện tại `IDN-4222`; nhân viên `IDN-4031`. Thay tại chỗ định danh đang dùng (email chưa có thì thêm, không phải định danh chính), phát `identity.user.contact_changed.v1` (`userId`, `identifierType`, `changedAt`). Email chuẩn hoá chữ thường, blind index context `identifier:email`. Còn thiếu: báo cho SĐT/email cũ (`TODO(contact-alert)`), xoá định danh, mẫu email OTP (`TODO(notification-contract)`) |
| Google/Apple (app) | `SocialLoginService` + `NimbusSocialTokenVerifier`: id_token từ SDK, kiểm chữ ký theo JWKS của provider (Nimbus cache, tự tải lại khi gặp `kid` lạ), `iss` (Google `https://accounts.google.com`/`accounts.google.com`, Apple `https://appleid.apple.com`), `aud` thuộc `identity.social.{google,apple}.client-ids` (rỗng = tắt provider, trả `IDN-5031`), `exp`, `nonce` do server cấp và dùng một lần (Apple: id_token chứa SHA-256 hex của nonce, app đưa băm vào SDK). Khoá liên kết `(provider, issuer, subject)` ở `federated_identity`; không bao giờ tự gộp theo email; mỗi tài khoản một liên kết cho mỗi provider (`IDN-4091`). Đăng nhập chỉ bằng mạng xã hội: `amr=[fed]`, `acr=1`, không cấp device trust token; lần đầu kèm OTP: `amr=[fed, otp]`, `acr=2`, có device trust token. Thiếu consent hoặc sai OTP ở `/complete` không làm mất vé. Còn thiếu: luồng web chuyển hướng (`TODO(social-web)`, Apple cần client_secret JWT), Facebook/VNeID (Phase 2), gỡ liên kết (`POST /me/federated/{provider}`), lưu email từ IdP, xử lý thông báo thu hồi của Apple (server-to-server notification) |
| Webview đối tác | `PartnerLoginService`: mỗi đối tác một dòng `idp_config` (`provider_code=PARTNER_OIDC`, `channel_code` = MOMO/GPBANK, `issuer_url`, `client_id`, `scopes`, `attribute_mapping` với khoá `phone`/`phoneVerified`, mặc định `phone_number`/`phone_number_verified`); secret ở `identity.partner.client-secrets.<KÊNH>` (`TODO(vault)`); `identity.partner.redirect-uri` là trang SPA nhận code (phải khai ở IdP đối tác). Khoá liên kết `(PARTNER_OIDC, issuer, subject)`; lần đầu tin SĐT đối tác đánh dấu đã xác thực (thiếu hoặc chưa xác thực thì `IDN-4031`): có tài khoản theo SĐT thì liên kết, chưa có thì `IDN-4223` kèm `partnerTicket` rồi `/register` với consent. Phiên luôn hạn chế: `auth_session.scope = booking:self` (migration `V202610261000`), claim `scope` trong token (giữ qua refresh), `chn` = mã đối tác, `amr=[fed]`, `acr=1`, không cấp device trust token. Gateway phải coi token có `scope` là chỉ được làm việc trong scope. Scope lấy từ `partnerChannels.<KÊNH>.scopes` của policy. Còn thiếu: giới hạn số đối tác đang bật ở cấu hình, thời hạn phiên riêng cho webview (đang 30 ngày như phiên khách) |
| Consent khi đăng ký | `/register` kiểm consent với danh mục của customer-service (`ConsentCatalogPort`, cache 5 phút, dùng bản cũ tối đa 1 giờ rồi fail-closed 503). Server đặt `acceptedAt`. **Đang tạm tắt** đối chiếu với danh mục (`identity.customer.consent-check=false`, biến `IDENTITY_CONSENT_CHECK`; `TODO(consent-catalog)`): chỉ kiểm định dạng mã, trùng, tối đa 20 mục, không kiểm mục bắt buộc/phiên bản/mã lạ. Bật lại trước khi lên môi trường thật. Gốc URL `identity.customer.base-url` (biến `IDENTITY_CUSTOMER_BASE_URL`; local `http://localhost:8086`). customer-service đã có `GET /internal/v1/consent-purposes` đúng hợp đồng mục 9. Còn thiếu: mTLS tới customer-service (TODO trong `IdentityBeans`) |
| `auth_session.user_device_id`, `deviceRef` | `user_device_id` chỉ ghi khi đăng nhập bằng khoá thiết bị (phiên gắn thiết bị, gỡ thiết bị thì thu hồi phiên). Các cách đăng nhập khác chưa gửi `platform` nên vẫn NULL; `deviceRef` là metadata client tự khai. Ghi thiết bị cho mọi lần đăng nhập (trigger `NEW_DEVICE` của `risk`) để plan sau |
| Khoá thiết bị | Module `device` + `DeviceKeyAuthService` (mục 7.3), chỉ mobile (`IOS`/`ANDROID`), EC P-256 ES256, public key SPKI DER base64url. `POST /api/v1/auth/device-key/register/challenge` rồi `/register` `{challengeId, deviceId, platform, deviceName?, publicKey, signature}` (201 `{deviceId, credentialId}`; cần token realm khách, `scope` null, `amr` có `otp`, `auth_time` ≤ 10 phút, nếu không `IDN-4031`/`IDN-4034`); `POST .../challenge {credentialId}` và `.../login {challengeId, credentialId, signature, channel}` không cần token, rate limit 30/5 phút theo IP (dùng chung hai bước). Thông điệp ký `idn-devkey-v1:<REGISTER|LOGIN>:<challengeId>:<nonce>`; challenge `idn:chal:{sha256}` 2 phút, dùng một lần kể cả khi chữ ký sai, gắn với `sub`+`sid` (đăng ký) hoặc `credentialId` (đăng nhập); `credentialId` lạ vẫn nhận challenge. `credentialId` do server sinh. Đăng nhập: `amr=[devkey]`, `acr=2`, phiên khách 30 ngày gắn `user_device_id`, không cấp device trust token; ghi `last_used_at`/`last_seen_at` bằng UPDATE có điều kiện `status = 'ACTIVE'` trong cùng transaction với kiểm tài khoản và mở phiên (thiết bị bị gỡ chen giữa thì `IDN-4011`, không sống lại). Hai lượt gắn song song đụng chỉ mục duy nhất trả `IDN-4091`. Mỗi thiết bị một khoá ACTIVE (partial unique index `V202610291100`), gắn lại thì thay khoá (`device.revoked` lý do `REPLACED`); tối đa 5 thiết bị có khoá, vượt thì thu hồi thiết bị `last_seen_at` cũ nhất (`LIMIT`). `GET /api/v1/me/devices` (`current` = thiết bị của phiên trong token, `Cache-Control: no-store`), `DELETE /api/v1/me/devices/{id}` (204; thiết bị và khoá `REVOKED`, phiên mở bằng thiết bị bị thu hồi lý do `DEVICE_REVOKED`, migration `V202610291000`; không cần step-up). Phát `identity.device.bound.v1`, `identity.device.revoked.v1` (không có tên thiết bị/public key). `device_hash` = SHA-256 của `deviceId`; `deviceName` không log. Còn thiếu: attestation App Attest/Play Integrity để nâng `acr=3` (`TODO(attestation)`), passkey WebAuthn (web, plan riêng), ghi `user_device` cho cách đăng nhập khác, `deviceBinding` của ví và `/internal/v1/users/{id}/devices/{deviceId}/binding` |
| Lưu trữ | Adapter ghi dữ liệu dùng `JdbcClient`, lệch baseline (JPA); chuyển sang JPA nếu đội yêu cầu |
| Denylist | Đã có `sid` và mốc `uid` (đặt trong `revokeAll`). Chưa có `jti` vì chưa có use case thu hồi riêng một token |
| `GET /internal/v1/users/{id}/contacts` | Đã có. Xác thực bằng chứng chỉ client (mTLS): CN phải nằm trong `identity.internal.contacts-callers` (mặc định `customer`, biến `IDENTITY_INTERNAL_CONTACTS_CALLERS`), trích bằng X.509 trong `IdentitySecurityConfig`. Rate limit `identity.internal.contacts-rate-per-minute` (mặc định 600) theo CN. Mỗi lần gọi ghi `identity.contacts.accessed.v1` (không PII) trong cùng transaction, lỗi audit thì không trả dữ liệu. Còn thiếu: bật TLS `client-auth` + truststore ở môi trường thật, cảnh báo đột biến, `/internal/**` còn lại vẫn `denyAll` |
| API nội bộ khác | `POST /internal/v1/sessions/{sid}/revoke` (lý do `ADMIN`, idempotent, 204), `POST /internal/v1/tokens/introspect` (body `{token}`; không hợp lệ/hết hạn/thu hồi/realm lạ chỉ trả `{"active": false}`, hợp lệ trả claim; Redis lỗi 503; dùng chung `TenantJwtDecoders` với resource server), `GET /internal/v1/users/{id}/authz-context` (vai trò ACTIVE kèm permission, phạm vi và `application` từng vai trò, cộng bản gộp; đọc DB nên mới hơn claim token). Mỗi endpoint chỉ mở cho CN trong `identity.internal.session-revoke-callers`, `introspect-callers`, `authz-context-callers` (mặc định rỗng: chưa ai gọi được). Còn thiếu: chốt danh sách service được gọi từng endpoint, đưa danh tính người gọi vào `identity.session.revoked.v1`, rate limit cho introspect/authz-context |
| `/internal/v1/customers/**` | API cho customer-service (spec customer-service mục 10.2), module `account` (`CustomerAdminApi`/`CustomerAdminService`, `InternalCustomersController`). mTLS: CN trong `identity.internal.customer-admin-callers` (mặc định rỗng; môi trường thật đặt `customer`, biến `IDENTITY_INTERNAL_CUSTOMER_ADMIN_CALLERS`). Chỉ tài khoản realm `CUSTOMER` chưa `DELETED`; realm khác trả 404 như không tồn tại. `POST /lookup {phone}` → `{userId, status}` hoặc 404 (blind index, rate limit `identity.internal.customer-lookup-rate-per-minute` = 600 theo CN, quá thì `IDN-4291`); `POST /status {userIds[≤50]}` → `[{userId, status}]` theo thứ tự gửi, bỏ id lạ/không phải khách (quá 50 hoặc có null `IDN-4222`); `GET /{userId}` → `{userId, status, disabledReason, createdAt, lastLoginAt, phoneMasked, emailMasked, federatedProviders[]}` (che trong identity: `+84******678`, `n***@example.com`); `POST /{userId}/disable {reasonCode ≤64, actorUserId}` (204, gọi `AccountApi.disable` với `disabledBy = actorUserId`: thu hồi phiên, phát `user.disabled`; đã vô hiệu thì không làm gì) và `POST /{userId}/enable {actorUserId}` (204, gọi `AccountApi.enable` với `enabledBy = actorUserId`, idempotent). Lookup/detail có dữ liệu thì ghi `identity.customer.accessed.v1` trước khi trả (fail-closed). Mọi phản hồi `no-store`. Còn thiếu: cảnh báo đột biến lookup |
| Admin RBAC | Đã có controller: `PUT /api/v1/admin/users/{id}/roles` (body `roleCode`, `scope`), `DELETE .../roles/{roleCode}` (thêm so với B.8.2), `GET /admin/role-matrix`, `POST .../simulate`, `GET /admin/role-assignments` (chờ duyệt, thêm), `POST .../approve`/`reject`, `POST /admin/users/{id}/disable`/`enable`. Quyền kiểm bằng `AdminPermissionGuard` theo vai trò hiện hành trong DB (permission `identity.user.manage`, `identity.role.approve`), không theo claim token. **Application** (migration `V202611041000`): bảng `identity.application` (`app_code` `identity`/`ticket`/`notification`/`file`), `role.application_id` và `permission.application_id` NOT NULL; mã permission dạng `<app>.<resource>.<action>` (CHECK `ck_permission_permission_code`, đoạn đầu = `app_code` kiểm bằng trigger), role chỉ chứa permission cùng application (trigger trên `role_permission`; `V202611051000` kiểm dữ liệu sẵn có và chặn đổi `application_id` của role/permission làm lệch cặp đã gắn, cùng ràng buộc `ck_role_permission_same_application`); `SYSTEM_ADMIN`/`USER_ADMIN` thuộc `identity`, 15 vai trò nghiệp vụ thuộc `ticket` (`ApplicationMigrationIntegrationTest` kiểm đúng tập này). `V202611041100` seed thêm 13 permission (10 `notification.*`, `identity.app_access.grant`/`approve`, `identity.staff.view`) và 5 vai trò: `NOTIFICATION_ADMIN` (nhạy cảm), `NOTIFICATION_TEMPLATE_EDITOR`, `NOTIFICATION_SUPPORT`, `NOTIFICATION_AUDITOR` thuộc `notification`; `APP_ACCESS_MANAGER` thuộc `identity` (nhạy cảm, `required_scope_keys = {applications}`). `V202611241100` seed 4 permission `file.*` (`file.asset.view`, `file.history.view`, `file.config.view`, `file.config.manage`; admin API của vsp-file-platform) và 2 vai trò thuộc `file`: `FILE_ADMIN` (nhạy cảm, cả 4 quyền), `FILE_VIEWER` (3 quyền `*.view`). `V202611301000` seed application `customer` (vsp-customer-service), 5 permission (`customer.account.view`, `customer.account.manage`, `customer.stats.view`, `customer.export.request`, `customer.export.approve`) và 4 vai trò: `CUSTOMER_CARE_AGENT` (`account.*`), `CUSTOMER_STATS_ANALYST` (`stats.view`, `export.request`), `CUSTOMER_STATS_APPROVER` (`stats.view`, `export.approve`), `CUSTOMER_ADMIN` (nhạy cảm, cả 5); seed bằng migration vì application chưa tạo được qua API. Gán `APP_ACCESS_MANAGER` kiểm `scope.applications` là mảng không rỗng, mỗi phần tử `"*"` (mọi app ACTIVE trừ `identity`) hoặc mã app ACTIVE khác `identity` (sai thì `IDN-4222`). `AppAccessApi` (`AppAccessService`) tính quyền cấp/duyệt theo application (spec 5.2): role `identity` chỉ qua `identity.user.manage`/`identity.role.approve`; app khác thêm đường vai trò ACTIVE mang `identity.app_access.grant`/`approve` có phạm vi chứa app (đọc theo từng vai trò, không dùng `attrs` gộp), đường này không tự cấp/duyệt cho chính mình nhưng được tự thu hồi; vai trò mang permission `identity.*` (dữ liệu lệch mà DB đã chặn) cũng coi là vai trò `identity`, chỉ đi đường GLOBAL; người tạo yêu cầu không duyệt được yêu cầu đó ở mọi đường (`requireForRequest` trả `IDN-4031`, domain cũng chặn); thu hồi (`REVOKE`) dùng quyền và phạm vi như gán; gán hoặc duyệt yêu cầu cho vai trò của app `DISABLED` trả `IDN-4222` (thu hồi, rà soát và từ chối yêu cầu thì vẫn được); `RbacService` tự kiểm lại ở `assign`/`approve` (`IDN-4222`) và `syncGroupRoles` không cấp mới vai trò của app không ACTIVE (vai trò group đã cấp vẫn giữ tới khi group thôi cấp). `AppAccessApi.applications` trả app người gọi có quyền, không xét trạng thái app (GLOBAL: mọi app kể cả `identity`; `"*"`: mọi app trừ `identity`; mã cụ thể: các mã đó). Endpoint admin nối vào `AppAccessApi` (kiểm thô bằng `AdminPermissionGuard.requireAny`/`requireRecentAny` rồi kiểm phạm vi): gán `PUT .../roles` và thu hồi `DELETE .../roles/{roleCode}` cần `identity.user.manage` hoặc `identity.app_access.grant` (step-up) và `requireForRole` với `GRANT`/`REVOKE`; duyệt/từ chối cần `identity.role.approve` hoặc `identity.app_access.approve` (step-up) và `requireForRequest` với `APPROVE` (không tự duyệt qua đường APP_*, app `DISABLED` thì `IDN-4222`) hoặc `REJECT` (cùng quyền và phạm vi, không kiểm hai điều đó); rà soát `recertify` cùng quyền đó và `requireForRole(APPROVE)`; `GET /admin/role-assignments`, `GET /admin/role-recertifications` chỉ trả dòng của application người gọi duyệt được, kể cả app `DISABLED` (để còn từ chối, rà soát, thu hồi); `GET /admin/role-matrix?app=` (`identity.user.manage` hoặc `identity.app_access.grant`) chỉ trả vai trò của application người gọi gán được, kể cả app `DISABLED` (`app` lọc thêm, app ngoài phạm vi trả rỗng); `GET /admin/applications` chỉ trả application ACTIVE (`{code, nameVi}`) người gọi gán hoặc duyệt được; `POST .../simulate` vẫn chỉ `identity.user.manage`. Ngoài phạm vi trả `IDN-4031`. Migration seed `SYSTEM_ADMIN` cho `ticket-staff`; `V202610221000__identity_seed_staff_roles.sql` seed thêm `USER_ADMIN` và 15 vai trò nghiệp vụ (marketing, phòng vé, quầy, điều hành, hoàn tiền, giá, CSKH, kế toán, kiểm toán) và ma trận permission; chưa seed `staff_group_role_mapping` vì chưa chốt tên group authentik. **Người quản trị đầu tiên phải gán bằng SQL**. **Quản trị qua API (spec `2026-11-28-staff-admin-api-design`, migration `V202611281000`)**: vai trò và mã quyền mới tạo qua API, không seed bằng migration nữa (trừ application `identity`, chỉ đọc qua API). `/api/v1/admin/permissions` (GET; POST/PATCH/DELETE cần `identity.role.manage` + step-up; xoá mã còn trong vai trò `IDN-4093`) và `/api/v1/admin/roles` (GET, `/{code}`; POST, PUT có `expectedVersion` → `IDN-4092`, `/{code}/archive`; đổi khoá phạm vi khi còn người giữ, lưu trữ khi còn người giữ/yêu cầu chờ/map group → `IDN-4093`); `role.status` `ACTIVE`/`ARCHIVED` (lưu trữ không gán được, ẩn khỏi `role-matrix`). `identity.role.manage` chỉ cấp `SYSTEM_ADMIN`; xem danh mục còn được với quyền gán (lọc theo app gán được). Đổi tập quyền có hiệu lực ngay trong identity, trong token ≤ 15 phút. Phát `identity.role.changed.v1`, `identity.permission.changed.v1`. Duyệt chéo khi gán vai trò nhạy cảm theo policy `roles.fourEyesApproval` (thiếu = bật); seed staff v2 tắt: người gán áp dụng ngay, vẫn bắt buộc MFA (`PENDING_MFA`; gán lại vai trò đang ACTIVE thì giữ ACTIVE); vai trò của `identity` (hoặc mang `identity.*`) luôn qua bốn mắt, và khi tắt thì không tự cấp vai trò nhạy cảm cho chính mình (`IDN-4031`). Lịch sử yêu cầu cắt `limit` sau khi lọc app. Gán nhận `reason` (≤ 500) lưu `role_assignment_request.reason`, `user_role.grant_reason` (gán lại ghi đè, group SSO `null`, không vào sự kiện). `GET /role-assignments?status=&userId=&limit=`: PENDING như cũ (không giới hạn), trạng thái khác là lịch sử (một trong bốn quyền gán/duyệt, app gán hoặc duyệt được, `limit` 1..500, mặc định 100); hàng chờ, lịch sử, `role-recertifications` kèm `user`/`requester`/`approver`/`grantedBy` (mã, tên), no-store; `role-matrix` thêm `nameVi`, `permissionDescriptions`. Thu hồi vai trò mang `identity.user.manage` hoặc vô hiệu tài khoản mà realm không còn admin ACTIVE khác → `IDN-4093` (job vô hiệu không áp). Còn thiếu: duyệt chéo cho sửa vai trò/mã quyền, giao quyền định nghĩa vai trò theo app, quản lý `staff_group_role_mapping` qua API, tách deployment `identity-admin` |
| Vai trò chờ MFA | Duyệt bốn mắt vai trò nhạy cảm khi người được gán chưa có phiên còn hiệu lực qua MFA (`amr` chứa `mfa`) thì vào `PENDING_MFA` (chưa có quyền, chưa phát `role.assigned`); có phiên MFA thì `ACTIVE` ngay. Mỗi lần SSO thành công (bắt buộc `amr=mfa`) gọi `RbacApi.activatePendingMfa`: chuyển sang `ACTIVE` và phát `role.assigned` (`approvedBy` = người duyệt). Job `PendingMfaLockJob` (`identity_mfa_deadline_lock`, mỗi giờ, `identity.rbac.pending-mfa-check-ms`) khoá (`LOCKED`) vai trò quá 7 ngày kể từ lúc duyệt và phát `role.revoked`; muốn có lại phải gán và duyệt lại. `user_role.granted_at` giờ do app ghi (lúc vào trạng thái hiện tại). Còn thiếu: chuyển job sang job-service (nhiều pod có thể phát trùng `role.revoked`), màn admin xem vai trò đang chờ MFA |
| Danh bạ nhân viên | `GET /api/v1/admin/users?q=&page=&size=` (tối đa 100/trang; `q` tìm "chứa" trên tên không dấu hoặc đúng mã nhân viên; trả `userId`, `employeeCode`, `displayName` đã giải mã, `departmentCode`, `status`, `roles`, `ssoLinked`; `Cache-Control: no-store`) và `POST /api/v1/admin/users {employeeCode, displayName, departmentCode?}` (201, tài khoản `PENDING` chưa đăng nhập được, phát `identity.user.provisioned.v1`). Tìm cần `identity.user.manage` hoặc `identity.staff.view`; tạo trước cần `identity.user.manage` (step-up). Chỉ realm nhân viên (`StaffDirectoryService`, module `staffbroker`); trạng thái/vai trò/liên kết lấy qua `api` module khác, không join chéo bảng. Lần SSO đầu: mã nhân viên từ IdP (chuẩn hoá chữ hoa) khớp tài khoản tạo trước thì gắn danh tính IdP vào đó và kích hoạt (giữ vai trò đã gán, vai trò chờ MFA có hiệu lực luôn); mã đã thuộc tài khoản gắn SSO khác thì `IDN-4031`, không tự gộp; mã nhân viên trùng khi đồng bộ hồ sơ trả `IDN-4091` thay vì 500. Lọc thêm (`status`, `roleCode`, `app` theo vai trò ACTIVE, `ssoLinked`; AND với nhau và với `q`): mỗi module trả tập id qua `api`, `staff_profile` lọc bằng `ANY`/`NOT ANY`. `GET /api/v1/admin/users/{id}` (`identity.user.manage`, no-store): hồ sơ, `status`, `disabledReason`, `lastLoginAt` (~1 giờ), `createdAt`, `ssoLinked`, mọi vai trò khác REVOKED (`grantSource`, `grantReason`, `grantedBy` = người gán, với vai trò nhạy cảm là người duyệt), yêu cầu PENDING. Phiên: `GET/DELETE /api/v1/admin/users/{id}/sessions[/{sid}]` (xem: `user.manage`; thu hồi: step-up, lý do `ADMIN`; không trả IP/user agent; sid của người khác 404, sid đã thu hồi 204). Khoá nhân viên `POST /api/v1/admin/users/{id}/disable {reasonCode, note?}`: `reasonCode` thuộc `StaffDisableReason` (`RESIGNED`, `LONG_LEAVE`, `SUSPENDED`, `COMPROMISED`, `OTHER`; sai `IDN-4222`), `note` ≤ 500 bắt buộc khi `OTHER`, lưu `user_account.disabled_reason` = mã, `disabled_note` = ghi chú (migration `V202611301100`; kích hoạt lại xoá cả hai; không vào sự kiện); body cũ `{reason}` (văn bản ≤ 64) vẫn nhận. Mã hệ thống `INACTIVE`, `IDP_DEACTIVATED` không chọn được. Chi tiết trả thêm `disabledNote`. Mọi `/admin/users/{id}/**` kiểm realm nhân viên sau quyền và step-up (`AdminPermissionGuard.requireStaffTarget`; khách, không có, `DELETED` → `IDN-4041`). Tên nhân viên cho module khác qua `shared/port/StaffRefPort` (adapter ở `staffbroker`). Còn thiếu: sửa/xoá tài khoản tạo trước, audit việc xem tên nhân viên, tìm khách hàng (thuộc customer-service) |
| Step-up `USER_ADMIN` | Thao tác quản trị có ghi (gán/thu hồi vai trò, duyệt/từ chối, vô hiệu/kích hoạt, tạo trước nhân viên) dùng `AdminPermissionGuard.requireRecent`: kiểm quyền (thiếu thì `IDN-4031`) rồi claim `auth_time` ≤ 10 phút (quá thì `IDN-4034`); thao tác chỉ đọc không cần. SPA gọi `POST /backoffice/v1/auth/step-up` (token nhân viên) nhận `authorizationUrl` có `prompt=login&max_age=0`; callback SSO nhận ra state step-up (gắn `sid`, `uid`, thời điểm bắt đầu) và kiểm `amr=mfa`, `auth_time` của id_token không cũ hơn lúc bắt đầu (lệch đồng hồ 60 giây; IdP bỏ qua `prompt=login` thì `IDN-4031`), danh tính IdP đúng người của phiên; rồi `SessionApi.reauthenticate` đẩy `auth_session.authenticated_at` (migration `V202610251200`) và phát `login_succeeded` với `method=sso-step-up`; không mở phiên mới, không đồng bộ hồ sơ/vai trò. SPA đổi mã qua `/sso/exchange` như đăng nhập, token mới có `auth_time` mới. Phiên đăng nhập bằng mật khẩu (`amr` có `pwd`) xác thực lại qua `POST /backoffice/v1/auth/step-up/password` (xem dòng "Mật khẩu nhân viên"). Claim `auth_time` mọi token giờ lấy từ `authenticated_at` (mặc định bằng lúc tạo phiên). Hạn 10 phút đọc từ policy (`stepUp.maxAge`). Còn thiếu: thu hồi refresh token cũ khi `exchange` cấp cặp mới cho cùng phiên, step-up cho `REFUND_APPROVE`/`OPS_RUN_CANCEL` là việc của BC tương ứng (đọc `auth_time` trong token) |
| Mật khẩu | `credential` (Argon2id m=19MiB t=2 p=1, `params_version` + băm lại khi login, bulkhead `identity.credential.hash-concurrency`, tối thiểu 10 ký tự), `POST /auth/login` (SĐT + mật khẩu; sai/SĐT lạ đều `IDN-4011`, dummy hash chống lộ qua thời gian; sai 5 lần khoá 15 phút `IDN-4231` qua `idn:lock:{uid}`; rate limit theo IP 30/5 phút và theo SĐT 10/15 phút; phát `login_failed` không PII), `register` nhận `password` tuỳ chọn, `PUT /me/password` (đã có mật khẩu: cần mật khẩu cũ; chưa có: cần OTP của chính SĐT; thành công thu hồi mọi phiên, phát `identity.credential.changed.v1`). Còn thiếu: kiểm tra mật khẩu bị lộ (`TODO(breached)`), benchmark tham số Argon2, metric `identity_hash_queue_depth`, tách pod `identity-auth` |
| MFA đăng nhập mật khẩu, quên mật khẩu | `POST /auth/login` trả 202 `{mfaRequired, mfaToken, methods:[SMS], expiresAt}` khi thiếu hoặc sai `deviceTrustToken` (trigger NEW_DEVICE; `deviceRef` do client tự khai chỉ là metadata phiên, không dùng để bỏ qua MFA); `POST /auth/mfa/verify` (OTP purpose `STEP_UP`, sai 3 lần khoá 30 phút, token dùng một lần, TTL 5 phút `idn:mfa:{sha256}`) cấp phiên `amr=[pwd,otp]`, `acr=2`. "Ghi nhớ thiết bị": mỗi lần đăng nhập có OTP (`/register`, `/otp/verify`, `/mfa/verify`) trả `deviceTrustToken` (32 byte ngẫu nhiên, server chỉ lưu SHA-256 ở Redis hash `idn:devtrust:{uid}`, hạn 180 ngày, tối đa 10 thiết bị); client lưu trong Keychain/Keystore và gửi lại ở `/auth/login`. Đăng nhập mật khẩu không cấp token mới. Quên mật khẩu và logout-all bỏ tin cậy mọi thiết bị (đổi mật khẩu khi đã đăng nhập thì không). Mất Redis thì chỉ phải MFA thêm một lần. Web đang nhận token trong body; nên chuyển sang cookie `HttpOnly` khi làm web. Chờ module `device`. `POST /auth/password/forgot` phản hồi giống nhau cho SĐT có/không có tài khoản (rate limit 1/60s và 5/giờ áp đều); `POST /auth/password/reset` (OTP purpose `RECOVERY`) đặt mật khẩu, gỡ khoá, thu hồi mọi phiên, phát `credential.changed` kind `PASSWORD_RESET`. Còn thiếu: GEO_VELOCITY và SENSITIVE_ACTION (cần module `risk`, `stepup`), TOTP/passkey/email làm yếu tố thứ hai, gửi lại OTP MFA (client đăng nhập lại). Policy chỉ đọc `mfa.triggers` (`NEW_DEVICE`); `mode`, `factors` chưa dùng |
| SSO nhân viên | `staffbroker` + `federation`: `GET /backoffice/v1/auth/sso/login?channel=BO|POS` (302 sang authentik, state/nonce/PKCE S256 ở Redis `idn:oidc:{sha256}` 10 phút, dùng một lần), `GET .../callback` (đổi code, kiểm id_token bằng Nimbus: chữ ký JWKS, iss, aud, nonce, hạn; **bắt buộc `amr` có `mfa`**; JIT tạo `user_account` + `federated_identity` + `staff_profile`; đồng bộ vai trò theo `staff_group_role_mapping.is_auto_grant` mỗi lần SSO qua `RbacApi.syncGroupRoles` (chỉ vai trò không nhạy cảm và không cần scope; cấp vai trò còn thiếu với `user_role.grant_source = SSO_GROUP`, thu hồi vai trò `SSO_GROUP` mà group không còn cấp; vai trò `ADMIN` gán tay không bị đụng; IdP không trả group nào thì thu hồi hết vai trò group); phiên 8 giờ, `amr=[fed,mfa]`, `acr=2`; không phát `user.registered`), rồi 302 về `identity.sso.post-login-redirect?code=<mã một lần 60s>` hoặc `?error=<IDN-xxxx>`; SPA gọi `POST .../exchange {code}` để nhận token (token không đi trên URL, Redis chỉ giữ `sid`); `POST .../backchannel-logout` (logout_token ký, thu hồi mọi phiên, bỏ qua người lạ; thiếu hoặc rỗng `logout_token` thì 401). Cấu hình: dòng `idp_config` (tenant `ticket-staff`, `provider_code=AUTHENTIK`, `client_id`, `issuer_url` dạng `https://<authentik>/application/o/<slug>/`, `scopes`, `attribute_mapping` JSON ví dụ `{"displayName":"name","employeeCode":"employee_code","department":"department","groups":"groups"}`), biến `identity.sso.client-secret`, `identity.sso.redirect-uri`, `identity.sso.post-login-redirect`. Chưa có dòng `idp_config` thì SSO trả 503. Máy dev: điền `.env` (gitignored; mẫu biến `IDENTITY_SSO_CLIENT_SECRET`, `AUTHENTIK_CLIENT_ID`, `AUTHENTIK_ISSUER_URI`), `set -a; source .env; set +a`, chạy `deploy/local/seed-sso.sh` rồi `mvn spring-boot:run -Dspring-boot.run.profiles=local`. **Redirect URI `identity.sso.redirect-uri` phải được khai trong provider authentik**, nếu không đổi code báo `invalid_client`/`invalid_grant`. Token nhân viên có claim `roles`/`perms`/`attrs` (đọc lại từ rbac mỗi lần cấp và refresh, nên đổi vai trò có hiệu lực trong ≤ 15 phút; `attrs` là phạm vi gộp của mọi vai trò ACTIVE); quyền quản trị trong identity vẫn kiểm theo DB ở `AdminPermissionGuard`. Còn thiếu: job `identity_staff_reconcile`, secret từ Vault (`client_secret_ref`) |
| Mật khẩu nhân viên | Phương thức thứ hai bên cạnh SSO (spec `2026-12-01-staff-password-login-design`), `StaffPasswordAuthService` trong `staffbroker`, chỉ chạy khi policy realm nhân viên có `password.enabled: true` (tắt thì `IDN-4031`; không có migration bật, môi trường thật bật bằng đề xuất và duyệt policy). `POST /backoffice/v1/auth/login {employeeCode, password, channel?}` (công khai; kênh `BO`/`POS`, mặc định `BO`): rate limit IP 30/5 phút, mã NV 10/15 phút; mã lạ, sai mật khẩu, chưa có mật khẩu đều `IDN-4011` (băm giả khi mã lạ, phát `login_failed` không PII); trạng thái tài khoản chỉ lộ sau khi mật khẩu đúng (tài khoản `PENDING` tạo trước chưa SSO lần nào cũng `IDN-4231`); thành công mở phiên `amr=[pwd]`, level 1, `acr=1`, TTL `session.absoluteTtl` (8 giờ), phát `login_succeeded` method `pwd`, trả `TokenPair`. Vai trò chờ MFA KHÔNG được kích hoạt. `POST /backoffice/v1/auth/step-up/password {password}` (token nhân viên, đúng chủ phiên, chỉ phiên có `amr` chứa `pwd`: phiên SSO trả `IDN-4031` vì phải xác thực lại ở IdP; sai `IDN-4014`, sai nhiều lần dẫn tới khoá như đăng nhập): `SessionApi.reauthenticate` rồi trả `TokenPair` mới. Cờ `identity.staff-password.counts-as-mfa` (mặc định `false`, **chỉ** `application-local.yml` bật; bật ngoài profile `local` thì service không khởi động, `LocalOnlyFlag`): phiên `amr=[pwd, mfa]`, level 2, `acr=2`, gọi `activatePendingMfa`. `ClientIpResolver` chuyển sang `shared/infrastructure/web` để dùng chung. Máy dev: chạy identity với `IDENTITY_SEED_STAFF_ADMIN_CODE`, `IDENTITY_SEED_STAFF_ADMIN_NAME`, `IDENTITY_SEED_STAFF_ADMIN_PASSWORD` (bean `LocalStaffAdminSeeder`, chỉ profile `local`: tạo nhân viên ACTIVE + mật khẩu, chạy lại thì đặt lại mật khẩu), rồi `deploy/local/enable-staff-password.sh <mã NV>` (SQL trực tiếp, không qua bốn mắt: thêm bản policy ACTIVE mới có `password.enabled: true` dựa trên bản đang chạy, gán `SYSTEM_ADMIN` ACTIVE; chạy lại an toàn; policy có hiệu lực sau ≤ 60 giây cache). **Lưu ý trước khi bật ở môi trường thật:** quyền quản trị (`AdminPermissionGuard`) và các BC khác không đọc `acr`/`amr`, nên phiên chỉ mật khẩu (`acr=1`) vẫn mang đủ quyền của vai trò nhạy cảm đã ACTIVE từ lần SSO trước; cần chốt lọc quyền nhạy cảm khi `acr<2` hoặc chấp nhận rủi ro này. Còn thiếu: MFA (TOTP) cho đăng nhập mật khẩu, admin đặt/reset mật khẩu, tự sinh mật khẩu mặc định khi tạo nhân viên và bắt đổi lần đầu (cờ `changeRequired` đã có) |
| Job định kỳ (mục 3.4) | Chạy trong service (`@Scheduled`, cấu hình `identity.jobs.*`, múi giờ `identity.jobs.zone` = `Asia/Ho_Chi_Minh`), mỗi pod một lượt, đều an toàn khi chạy song song; `TODO(job-service)`. `identity_disable_inactive` (`InactiveAccountDisableJob`, 02:30 hằng ngày): tài khoản ACTIVE realm nhân viên không đăng nhập 90 ngày (`last_login_at`, chưa đăng nhập thì `created_at`) bị vô hiệu như admin vô hiệu (`disabled_reason = INACTIVE`, thu hồi phiên, `user.disabled` với `disabledBy` null); mỗi tài khoản một transaction, đọc lại trước khi ghi, tối đa 500/lượt. `identity_recertify_reminder` (`RecertificationReminderJob`, 08:00 ngày 1 hằng tháng): vai trò nhạy cảm (`role.is_sensitive`) ACTIVE chưa rà soát 180 ngày (`last_recertified_at`, chưa có thì `granted_at`) thì phát `identity.role.recertification_due.v1`, không tự thu hồi; admin xem `GET /api/v1/admin/role-recertifications` và rà soát `POST /api/v1/admin/users/{id}/roles/{roleCode}/recertify` (204, `identity.role.approve`, step-up, không tự rà soát mình `IDN-4031`, vai trò không ACTIVE `IDN-4041`), phát `identity.role.recertified.v1`. `identity_expire_role_request` (`RoleRequestExpiryJob`, mỗi giờ, chạy ngay khi khởi động): yêu cầu PENDING quá 7 ngày sang `EXPIRED` bằng một UPDATE có điều kiện (duyệt sau đó `IDN-4222`). `identity_session_purge` (`SessionPurgeJob`, 03:00): xoá `auth_session` có `expires_at` quá 90 ngày (phiên đã thu hồi giữ hạn ban đầu), xoá `ip_address`/`user_agent` phiên tạo quá 365 ngày; lô 5000 dòng `FOR UPDATE SKIP LOCKED`, tối đa 200 lô/lượt. `identity_staff_reconcile` (`StaffReconcileJob`, 01:00, chỉ khi `identity.sso.reconcile.enabled=true`): đọc người dùng authentik (`GET /api/v3/core/users/`, token `IDENTITY_AUTHENTIK_API_TOKEN`, `TODO(vault)`; gốc API `identity.sso.reconcile.api-url` hoặc scheme+host của `issuer_url`), khớp `federated_identity.provider_subject` với trường `identity.sso.reconcile.subject-field` (mặc định `uid` = Subject mode "Hashed User ID"; đổi nếu provider dùng chế độ khác), tài khoản ACTIVE không còn liên kết tới người dùng authentik đang hoạt động thì vô hiệu (`IDP_DEACTIVATED`); authentik trả rỗng hoặc cần vô hiệu quá `max-disable-per-run` (20) thì dừng, log ERROR, không vô hiệu ai. Ngưỡng đọc từ cấu hình, chưa từ policy: khối `lifecycle` chưa vào policy engine, và seed `lifecycle.recertifyEvery: 6m` sẽ bị parser hiểu là 6 **phút** (`m` = phút), phải đổi thành `180d` trước khi đọc. Còn thiếu: chuyển sang job-service (hiện mỗi pod phát một lượt nhắc/sự kiện, consumer phải gộp trùng), kênh gửi nhắc rà soát cho người duyệt (chờ notification), xác nhận trường `uid` với bản authentik đang chạy, metric cho job |
| Giới hạn phiên | `SessionPolicyPort` theo realm (`RealmSessionPolicyAdapter`, đọc `session.*` của policy; mặc định): nhân viên tối đa 3 phiên, idle 30 phút; khách tối đa 5 phiên, không idle. Mở phiên vượt giới hạn thì thu hồi phiên cũ nhất (`SESSION_LIMIT`). Idle đo bằng `auth_session.last_active_at`, cập nhật ở mỗi lần refresh (`SessionApi.resume` gọi `SessionRepository.touch`: một câu UPDATE chỉ đẩy mốc lên và chỉ khi phiên chưa thu hồi; chỉ ghi DB cho realm có idle). Upsert `auth_session` giữ nguyên `revoked_at`/`revoke_reason` đã có (`COALESCE`), nên bản đọc cũ ghi đè sau lúc thu hồi không làm phiên sống lại; quá hạn thì thu hồi (`EXPIRED`) và refresh trả `IDN-4013`. Access token còn hạn của phiên đó bị chặn ngay qua denylist `sid`. Lưu ý client: chỉ refresh khi người dùng thao tác, nếu SPA tự refresh theo hẹn giờ thì idle không bao giờ xảy ra |
| Redis cluster | Script `refresh_rotate.lua` dùng nhiều khoá khác slot: chỉ chạy Redis đơn/sentinel |
| Jackson | Dùng `tools.jackson.databind.json.JsonMapper` (Jackson 3 của Boot 4); xác nhận khi build |

## A.6 Điểm lệch/mở cần chú ý
- OTP: thiết kế chốt sai 3 lần khoá 30 phút (BR-100, IDN-4233); SRS có một chỗ ghi 5 lần. Mặc định 3, cấu hình `identity.otp.max-attempts`.
- BR-101: phiên nhân viên 8 giờ hoặc chốt ca; mới có hằng số phiên khách 30 ngày trong `AuthService`.
- `user_role.grant_source` (`ADMIN`/`SSO_GROUP`, migration `V202610251100`) và `granted_by_user_id` giờ được ghi; dòng tạo trước migration nhận `ADMIN` nên không bị thu hồi tự động.
- Lý do thu hồi phiên phải thuộc tập CHECK của `auth_session.revoke_reason` (`LOGOUT`, `REUSE_DETECTED`, `ADMIN`, `ACCOUNT_DELETED`, `SHIFT_CLOSED`, `DEVICE_REVOKED`, ...).
- Body JSON hỏng, giá trị enum lạ, path variable sai kiểu hoặc thiếu query param bắt buộc (vd `app` ở `/me/authz`) trả 422 `IDN-4222` (`ProblemExceptionHandler`), không phải 500.
- Client OIDC dùng chung nằm ở module `federation` (`OidcClientApi`, `NimbusOidcClient`), trả claim thô; `staffbroker` ánh xạ sang `StaffIdentity` qua `FederatedOidcClient`. Decoder id_token cache theo IdP với bộ kiểm cố định (issuer, aud); nonce kiểm riêng mỗi lần (bản cũ gắn nonce vào decoder dùng chung, request song song có thể ghi đè nhau).
- `platform.gen_uuid_v7()` được thay bằng bản không cần pgcrypto (`V202610232250`): bản đầu chỉ chạy khi DB user tên `identity`. Hai migration `platform` mới (`V202610232200`, `V202610232250`) thuộc đội Platform ở môi trường thật, cần báo họ.
- Sự kiện đăng ký mang `requestId` (không phải `sid`).
- Ngoại lệ có chủ đích với mục 3.2 ("không bao trùm nhiều module"): `AuthService.register` và `loginWithOtp` bọc đăng ký (nếu mới), phiên, `recordLogin` và sự kiện `login_succeeded` trong một `UnitOfWorkPort`, chỉ qua `api` của từng module (không `@Transactional`). Lý do: không để có phiên mà thiếu sự kiện audit. Refresh token ghi Redis trong khối này; DB rollback thì token mồ côi chỉ dẫn tới `IDN-4013`.
- Redis lỗi: `ProblemExceptionHandler` trả 503 `IDN-5031` (mất kết nối hoặc timeout); `RedisRateLimiter` chuyển sang bộ đếm cục bộ theo instance, ngưỡng `limit / (2 x identity.rate-limit.expected-instances)` (mặc định 1 instance) và trần `identity.rate-limit.max-local-keys` (mặc định 100000; đầy thì từ chối khoá mới). Cũng bắt `RedisSystemException` (Sentinel failover). `spring.data.redis.timeout` và `connect-timeout` là 1 giây để Redis treo không giữ kết nối DB. Bộ đếm rate limit và OTP dùng script Lua INCR+EXPIRE nguyên tử; verify OTP xoá bản ghi nguyên tử (`consumeIfMatches`). Chưa có metric `identity_redis_unavailable_total`.
- IP khách lấy từ `X-Forwarded-For` theo `identity.web.trusted-proxy-count` (mặc định 1) phần tử tính từ phải; phần tử do client chèn ở đầu bị bỏ qua.
- Cache tenant có TTL 60 giây (mục 6), nên tenant bị vô hiệu hay đổi issuer có hiệu lực không cần khởi động lại. `TokenApi.issue` tự lấy tenant từ phiên; `iss` của token làm mới lấy từ tenant hiện hành, không từ dữ liệu lưu cùng refresh token. `kid` của `LocalSigningKeyProvider` có hậu tố ngẫu nhiên theo tiến trình để hai pod không trùng kid.
- Mốc `uid`: khi cấp token mà người dùng vừa bị thu hồi trong cùng giây, `iat` được đẩy lên giây kế tiếp để không bị loại nhầm bởi quy tắc `iat <= mốc`.

---

# PHẦN B. THIẾT KẾ (đã chốt)

## Thiết kế Identity Service (identity-service, BC-16) — Ticket Platform

| | |
|---|---|
| Phiên bản | 0.2 DRAFT, 2026-10-19. Đóng D-1 (xây identity-service mới), chốt ranh giới dữ liệu với customer-service, căn chỉnh SRS, thêm chuẩn bị cho ví |
| Phạm vi | Đăng nhập và quản lý danh tính cho 2 nhóm: **nhân viên** (SSO qua authentik, federate Entra ID) và **khách mua vé** (mật khẩu, OTP, Google/Facebook/Apple, VNeID, passkey/FaceID). Có chỗ cho xác nhận giao dịch tiền khi sau này làm ví |
| Quy mô | 10 triệu tài khoản. Giai đoạn đầu 300 nghìn DAU, mục tiêu 1 triệu DAU |
| Stack | Spring Boot 4.1, JDK 21, PostgreSQL, Redis, Caffeine, Kafka, Vault |
| Đi kèm | `identity-schema.sql` (DDL MVP), `identity-schema-wallet-ready.sql` (migration tương lai: PIN), `identity-erd.mermaid`, `identity-architecture.mermaid`, `wallet-payment-readiness.md`, `passenger-consent-kyc-proposal.sql` |
| Căn cứ | Bộ tài liệu baseline của Project: 00-ARCHITECTURE-BASELINE, 01-HIGH-LEVEL-ARCHITECTURE §13, 02-DATABASE-DESIGN, 04-SRS (EP-08-F-002, EP-15-F-007), 05-TECHSTACK-STANDARDS |

---

## 0. Tóm tắt quyết định

1. **Hot path không đi qua identity-service.** Gateway tự verify JWT ES256 bằng JWKS cache. identity-service chỉ xử lý login, refresh, thu hồi, quản trị.
2. **Hybrid session + JWT** (đúng baseline §13.1): access token 15 phút, refresh token opaque 30 ngày, xoay vòng mỗi lần dùng, phát hiện dùng lại theo họ token.
3. **Hai realm tách hẳn** (`ticket-customer`, `ticket-staff`): issuer riêng, khoá ký riêng, policy riêng.
4. **Nhân viên:** identity-service là OIDC relying party của authentik, rồi cấp token nội bộ. MFA do authentik thực thi, Identity kiểm tra `amr`.
5. **Khách hàng:** FaceID thực chất là khóa gắn thiết bị (hoặc passkey) được mở khóa bằng sinh trắc của máy. Server chỉ giữ public key.
6. **Identity không lưu hồ sơ cá nhân của khách.** Họ tên, ngày sinh, CCCD, consent, KYC thuộc BC-08 customer-service (`customer.customer.user_ref` trỏ về `identity.user_account.id`). Chỉ có `staff_profile` tối thiểu cho nhân viên. Chi tiết ở mục 2.
7. **Audit không có bảng riêng trong PG-IDENTITY.** Mọi sự kiện đi qua outbox, Kafka, rồi BC-21.
8. **Pod login tách deployment riêng** để băm mật khẩu (tốn CPU) không làm chậm refresh trong ngày mở bán.
9. **Redis lỗi:** route nhạy cảm và backoffice từ chối (fail-closed). Route thường không phụ thuộc Redis nên không bị ảnh hưởng.
10. **Đây là service mới (đóng D-1).** iam-service hiện có của nền tảng giữ nguyên, không sửa. Tên: schema `identity`, topic `identity.*`, mã lỗi `IDN-`, Redis prefix `idn:`. Mã miền baseline vẫn là BC-16 (IAM).
11. **Chuẩn bị cho ví, chưa xây ví.** Identity chỉ cung cấp phần xác thực: mức `acr`, xác nhận giao dịch gắn nội dung giao dịch (step-up), PIN, khoá gắn thiết bị. Số dư, hạn mức, KYC, sổ cái thuộc service khác. Xem mục 5.5, 7.6 và `wallet-payment-readiness.md`.

---

## 1. Chênh lệch so với baseline (cần quyết định)

Thiết kế này bám baseline. Các điểm dưới đây là chỗ khác hoặc mở rộng, cần chủ tài liệu xác nhận.

| # | Baseline đang nói | Thiết kế này | Lý do | Hành động |
|---|---|---|---|---|
| 1 | Schema `iam` "đã có, không sửa" (02-DB §2.1) và SRS D-12 "tái sử dụng iam-service" | Xây **identity-service mới** với schema `identity` riêng. iam-service cũ không đụng tới | Yêu cầu mới (2 realm, passkey, social, SSO, ABAC) quá khác, và chủ dự án đã quyết định | **D-1 đã đóng.** Cập nhật SRS D-12, EP-08-F-001, EP-08-F-002 từ "tái sử dụng IAM" sang "dùng identity-service" |
| 2 | Xoay khoá JWKS: chồng lấn ≥ 20 phút (§13.1) | Key cũ phải còn trong JWKS ≥ **25 phút** sau lần ký cuối | Token sống 15 phút và gateway cache JWKS 10 phút: 15 + 10 = 25. Với 20 phút sẽ có cửa sổ 5 phút token hợp lệ bị từ chối | Sửa §13.1 |
| 3 | Denylist theo `jti` | Thêm denylist theo `sid` và mốc `nbf` theo `uid` | Vô hiệu tài khoản phải chặn mọi token trong ≤ 60 giây (EP-15-F-007) nhưng không biết hết các `jti` đã cấp | Gateway MGET 3 key trong 1 round trip, chỉ cho route nhạy cảm và backoffice |
| 4 | SRS F-007: admin tạo tài khoản nội bộ, gửi email kích hoạt, người dùng tự thiết lập MFA | Nhân viên được tạo tự động lần đầu SSO (JIT), MFA do authentik. Admin chỉ gán vai trò, phạm vi, duyệt bốn mắt | Đăng nhập nhân viên qua SSO | Cập nhật bước 1 và 4 của F-007 |
| 5 | Hồ sơ hành khách, consent ở BC-08 | Giữ nguyên. Identity không có `user_profile`, `user_consent`. Chi tiết mục 2 | Tránh lưu PII ở hai nơi, thu hẹp thiệt hại nếu service lộ ra internet bị tấn công | Sửa 3 điểm lệch ở customer-service (mục 2.6) |
| 6 | Audit trail BC-21 dùng `platform-audit` | Identity phát sự kiện qua outbox, không có `audit_log` trong PG-IDENTITY | PG-IDENTITY là instance riêng | Xác nhận BC-21 consume topic `identity.*` |
| 7 | Service tin header `X-User-Id` do gateway đặt, bảo vệ bằng mTLS | Giữ nguyên. Tuỳ chọn tăng cường: internal JWT 60 giây khi cần chống giả header nếu một pod bị chiếm | Rủi ro đã nêu ở §13.1 | Quyết định D-2, không chặn MVP |
| 8 | Tên vai trò quầy: `COUNTER_STAFF` (01) và `COUNTER_AGENT` (04) | Dùng `role_code` cấu hình được, seed theo bản chốt | Hai tài liệu lệch nhau | Chốt một tên trước khi seed |
| 9 | BR-099: định danh chính của khách là **SĐT Việt Nam đã xác thực OTP**, email tuỳ chọn (bắt buộc nếu cần hoá đơn VAT). Khách vãng lai vẫn mua được | Đăng ký bắt buộc SĐT đã xác thực. Email tuỳ chọn. Social login không thay được SĐT: tài khoản tạo từ social phải bổ sung và xác thực SĐT trước khi giữ chỗ | Bản trước coi email và SĐT ngang nhau | Đã sửa policy (mục 6) |
| 10 | BR-100: OTP 6 số, hiệu lực 5 phút, tối đa 5 lần gửi/SĐT/giờ, **3 lần nhập sai thì khoá 30 phút**. Nhưng EP-08-F-001 (3a) ghi "sai 5 lần thì vô hiệu OTP" và EP-14-F-005 (4a) ghi "sai 5 lần trong 30 phút thì khoá 30 phút" | Policy theo BR-100 (3 lần, khoá 30 phút) | SRS tự mâu thuẫn. BR-100 là quy tắc gốc | Chốt 3 hay 5 rồi sửa hai feature còn lại |
| 11 | BR-101: phiên web/app hết hạn sau 30 ngày không hoạt động. Phiên backoffice và POS hết hạn sau **8 giờ hoặc khi chốt ca** | Staff `absoluteTtl` 8 giờ (bản trước 12 giờ). Phiên POS bị thu hồi khi nhận `pos.shift.closed.v1` | Bản trước lệch SRS | Đã sửa policy. Cần BC-10 phát sự kiện chốt ca |
| 12 | EP-08-F-001 bước 3 và 4: một luồng "tạo customer-service + tài khoản IAM, phát `customer.registered.v1`, ghi consent" | Đảo thứ tự: Identity tạo tài khoản và phát `identity.user.registered.v1` (không chứa PII), customer-service tạo hồ sơ rồi ghi consent, sau đó mới phát `customer.registered.v1` | Giữ PII ngoài Kafka và ngoài identity | Sửa bước 3, 4 của feature |

---

## 2. Ranh giới trách nhiệm và nơi lưu dữ liệu

> BC-08 trước gọi là **passenger**, nay là **customer-service** (`vsp-customer-service`, schema `customer`, bảng `customer.customer` giữ `user_ref`, topic `customer.*`, CN mTLS `customer`). Tài liệu baseline và một số file tham chiếu cũ vẫn dùng tên passenger.

### 2.1 Ai sở hữu dữ liệu nào

| Dữ liệu | Nơi lưu | Cách lưu | Thời gian giữ |
|---|---|---|---|
| SĐT, email đăng nhập | Identity: `user_identifier` | Mã hoá + blind index | Theo vòng đời tài khoản, ẩn danh khi xoá |
| Mật khẩu, MFA, passkey, khoá thiết bị, phiên, vai trò, khoá ký | Identity | Như mục 4 | Như mục 4 |
| Họ tên | customer-service: `customer.customer` | `full_name_enc` + `full_name_search` (không dấu, để quầy tìm). Họ tên trên vé là bản chụp tại lúc đặt, không đổi theo hồ sơ | Ẩn danh hoá sau 24 tháng, giữ giao dịch (baseline) |
| Ngày sinh | customer-service | Quy tắc giá chỉ cần **năm sinh** (BR-103, EP-03-F-002). Ngày sinh đầy đủ chỉ lưu khi có nhu cầu, và phải mã hoá | Như hồ sơ |
| CCCD / giấy tờ | customer-service: `customer-service_document` | Số mã hoá + blind index, ảnh (nếu có) ở MinIO | 12 tháng sau chuyến cuối, xoá thật. **Nếu làm ví thì phải giữ lâu hơn, xem 2.6** |
| Consent | customer-service | Sổ cái chỉ ghi thêm theo từng mục đích (đề xuất DDL `consent_record`) | Suốt vòng đời + 3 năm (NĐ13 Điều 11) |
| KYC | customer-service | `kyc_status` trên hồ sơ + bảng kết quả xác minh (nguồn, thời điểm, mức) | Theo hồ sơ. Nếu làm ví thì theo luật phòng chống rửa tiền |
| Hồ sơ nhân viên (mã NV, tên hiển thị) | Identity: `staff_profile` | Đồng bộ từ authentik mỗi lần SSO, tên mã hoá | Theo vòng đời tài khoản |

| Không thuộc Identity | Thuộc về |
|---|---|
| Gửi OTP | BC-17 notification (Identity sinh và kiểm tra mã, notification chỉ gửi) |
| Quyết định nghiệp vụ theo permission | Từng BC tự kiểm tra |
| Audit lưu 10 năm | BC-21 |
| Xác thực đối tác API server-to-server | Partner Gateway (mTLS, OAuth2 client credentials, JWS) |
| Số dư, hạn mức, mức KYC, sổ cái ví | Service ví và payment, giai đoạn sau |

### 2.2 Vì sao hồ sơ nằm ở customer-service, không nằm ở Identity

1. **Hành khách có thể không có tài khoản.** Baseline cho mua vé vãng lai và gán đơn vào tài khoản sau khi đăng nhập đúng SĐT, nên `customer.user_ref` được phép null.
2. **Hành khách khác người đặt.** Danh bạ hành khách thường dùng chứa dữ liệu của người thứ ba, không phải của chủ tài khoản.
3. **Identity là service lộ ra internet nhiều nhất.** Giữ PII ra khỏi nó thì lộ hồ sơ không kéo theo lộ danh tính đăng nhập, và ngược lại.
4. **Luồng NĐ13 đã gom ở customer-service:** xuất dữ liệu, xoá, rút đồng ý đi qua `customer.pii.erased.v1`.

### 2.3 Luồng đăng ký

```mermaid
sequenceDiagram
    autonumber
    participant C as Client
    participant A as identity-auth
    participant K as Kafka
    participant P as customer-service BC-08

    C->>A: POST /api/v1/auth/register kem SDT, OTP, danh sach consent da chap nhan
    A->>A: Xac thuc OTP, tao user_account va user_identifier
    A->>K: outbox identity.user.registered.v1 - khong chua PII
    A-->>C: 201 kem token
    K->>P: identity.user.registered.v1
    P->>A: GET /internal/v1/users/id/contacts qua mTLS, lay SDT va email mot lan
    P->>P: Tao customer, ghi consent_record tu danh sach consent trong su kien
    P->>K: customer.registered.v1
```

- Sự kiện mang `userId`, `tenant`, `channel`, `sid`, `deviceRef`, danh sách `{purposeCode, policyVersion, acceptedAt}`. **Không mang SĐT, email, họ tên.**
- customer-service lấy SĐT và email qua API nội bộ có mTLS, giới hạn chỉ cho customer-service, ghi audit mỗi lần gọi. Cách này tránh để PII chạy qua Kafka.
- Identity chỉ làm trung gian chứng cứ đồng ý lúc đăng ký (client gửi lên cùng request đăng ký). Sổ cái consent là của customer-service.
- Nếu customer-service chậm hoặc lỗi, tài khoản vẫn đăng nhập được. customer-service tự retry vì consumer idempotent theo `userId`.
- **Họ tên nhập ở màn đăng ký** (SRS EP-08-F-001 bước 1) không đi qua Identity. Sau khi có token, client gọi customer-service `PUT /api/v1/me/profile`. Request đăng ký gửi Identity chỉ gồm SĐT, OTP, mật khẩu (nếu có) và danh sách consent.

### 2.4 VNeID và KYC

- **Đăng nhập bằng VNeID** thuộc Identity: chỉ lấy `sub`, lưu ở `federated_identity`.
- **Lấy họ tên, ngày sinh, CCCD để KYC** thuộc customer-service, với sự đồng ý riêng của người dùng. CCCD không đi qua Identity.
- Token không mang mức KYC, chỉ mang `acr` (độ mạnh xác thực). Luồng cần KYC (ví dụ hoàn tiền về ngân hàng) kiểm tra ở service nghiệp vụ lúc thực hiện.
- SRS đang xếp tích hợp VNeID xác thực hành khách vào ngoài phạm vi (OS-06, R3). Tài liệu VNeID chưa có trong Project, cách tách trên cần xác nhận lại khi có.

### 2.5 Xoá dữ liệu

Khi nhận `customer.pii.erased.v1`, `identity-admin` ẩn danh định danh, xoá credential, thu hồi mọi phiên (mục 4.1). Chiều ngược lại (Identity xoá trước) không tồn tại: xoá tài khoản luôn bắt đầu từ customer-service vì đó là nơi nhận yêu cầu theo NĐ13.

### 2.6 Ba điểm lệch trong baseline phía customer-service (cần sửa)

1. **Consent:** baseline chỉ có hai cột `consent_version`, `consent_at`. Không đủ để chứng minh theo từng mục đích và việc rút đồng ý. Cần bảng `consent_record`.
2. **Ngày sinh:** 01 §13.4 ghi phải mã hoá, nhưng DDL để `date_of_birth date` thường.
3. **CCCD:** BR-103 nói Phase 1 không lưu CCCD ở danh bạ, trong khi EP-08-F-003 lại mô tả lưu loại và số giấy tờ mã hoá. Hai chỗ mâu thuẫn nhau.

Thêm một điểm sẽ phát sinh **nếu làm ví**: hồ sơ nhận biết khách hàng phải giữ 5 năm theo Luật Phòng, chống rửa tiền 2022 (Điều 38), trong khi baseline xoá giấy tờ sau 12 tháng. Vì vậy `kyc_record` được thiết kế riêng, có thời hạn giữ riêng. Đề xuất DDL ở `passenger-consent-kyc-proposal.sql`, phân tích ở `wallet-payment-readiness.md`.

---

## 3. Thiết kế service

### 3.1 Một codebase, ba deployment

| Deployment (Spring profile) | Endpoint chính | Đặc điểm tải | Scale |
|---|---|---|---|
| `identity-auth` | login, register, OTP, social, passkey, device key, MFA | CPU nặng (Argon2id), burst lúc mở bán | HPA theo CPU, bulkhead riêng cho băm mật khẩu |
| `identity-token` | refresh, logout, revoke, JWKS | Nhẹ, đều | HPA theo RPS, ít pod nhất vẫn là 2 |
| `identity-admin` | SSO nhân viên, quản trị người dùng, vai trò, policy, job | Rất thấp, yêu cầu bảo mật cao | 2 pod, chỉ truy cập từ mạng nội bộ và VPN |

Tách như vậy để ngày mở bán, login storm không làm refresh chậm đi, và để bề mặt tấn công của admin nhỏ nhất.

### 3.2 Module trong identity-service

Theo chuẩn 05-TECHSTACK §3.2: mỗi module có `api`, `application`, `domain`, `infrastructure`. Module chỉ gọi nhau qua `api`, không `@Transactional` bao trùm nhiều module, DTO, domain model, JPA entity là ba lớp tách biệt.

| Module | Trách nhiệm | Bảng sở hữu |
|---|---|---|
| `account` | Vòng đời tài khoản, định danh, khoá/mở khoá | `user_account`, `user_identifier` |
| `credential` | Mật khẩu, rehash, danh sách mật khẩu bị lộ. Giai đoạn ví: PIN thanh toán | `credential_password`, (giai đoạn ví) `credential_pin` |
| `stepup` | Xác nhận giao dịch: tạo challenge gắn nội dung giao dịch, xác minh PIN hoặc chữ ký khoá thiết bị, cấp assertion một lần (mục 5.5, 7.6) | (Redis) |
| `federation` | Social, VNeID, OIDC đối tác, liên kết tài khoản | `federated_identity`, `idp_config` |
| `mfa` | OTP, TOTP, mã khôi phục, quyết định MFA theo rủi ro | `mfa_factor`, `mfa_recovery_code` |
| `device` | Thiết bị, passkey, device key | `user_device`, `credential_key` |
| `session` | Phiên, giới hạn 5 phiên, "Thiết bị của tôi" | `auth_session` |
| `token` | Cấp, xoay vòng, thu hồi token, quản lý khoá ký | `signing_key` |
| `rbac` | Vai trò, permission, phạm vi ABAC, duyệt bốn mắt | `role`, `permission`, `role_permission`, `user_role`, `role_assignment_request`, `staff_group_role_mapping` |
| `policy` | Nạp và đánh giá policy YAML | `tenant`, `tenant_policy` |
| `risk` | Rate limit, khoá tài khoản, tín hiệu bất thường | (Redis) |
| `staffbroker` | OIDC với authentik, JIT, đồng bộ hồ sơ nhân viên, map group sang vai trò | `staff_profile` (dùng thêm `rbac`, `federation`) |

### 3.3 Thư viện nền tảng dùng lại

| Nhu cầu | Thư viện baseline |
|---|---|
| Sinh ULID, error model | `platform-core` |
| Problem+json, correlation-id, versioning | `platform-web` |
| JWKS cache, `SecurityContext`, mã hoá trường (`@Encrypted`) | `platform-security` |
| Outbox, JPA auditing, soft delete | `platform-data` |
| Producer/consumer idempotent, retry, DLQ | `platform-messaging` |
| Rate limiter token bucket, cache | `platform-cache` |
| `Idempotency-Key` cho đăng ký, thêm định danh | `platform-idempotency` |
| Gửi OTP | `platform-integration` (SDK notification-service) |

### 3.4 Job (job-service BC-19)

| Job | Chu kỳ | Việc làm | Nguồn yêu cầu |
|---|---|---|---|
| `identity_disable_inactive` | Hằng ngày | Vô hiệu tài khoản nội bộ không hoạt động 90 ngày | BR-242 |
| `identity_recertify_reminder` | Hằng tháng | Nhắc rà soát quyền chạm tiền mỗi 6 tháng | BR-242 |
| `identity_mfa_deadline_lock` | Hằng ngày | Khoá vai trò nhạy cảm nếu quá 7 ngày chưa có MFA | EP-15-F-007 |
| `identity_expire_role_request` | Hằng giờ | Hết hạn yêu cầu gán vai trò quá hạn | |
| `identity_session_purge` | Hằng ngày | Xoá phiên quá hạn 90 ngày, ẩn danh IP/user_agent sau 12 tháng | 02-DB §15 |
| `identity_staff_reconcile` | Hằng đêm | Đối chiếu danh sách nhân viên với authentik, vô hiệu người đã nghỉ mà bị lỡ sự kiện back-channel | §7.4 |
| `identity_signing_key_rotate` | Theo lịch (đề xuất 90 ngày) | Chuyển trạng thái khoá theo bảng §5.4 | |

---

## 4. Dữ liệu

### 4.1 PostgreSQL (PG-IDENTITY, schema `identity`)

Chi tiết trong `identity-schema.sql` và `identity-erd.mermaid`. Điểm chính:

| Nhóm | Bảng | Ghi chú |
|---|---|---|
| Realm | `tenant`, `signing_key`, `tenant_policy`, `idp_config` | PK `int identity` (master data ít dòng) |
| Người dùng | `user_account`, `user_identifier`, `staff_profile` | PK ULID (uuid). `fillfactor=80` vì cập nhật nhiều. `staff_profile` chỉ có dòng cho nhân viên |
| Xác thực | `credential_password`, `federated_identity`, `mfa_factor`, `mfa_recovery_code` | |
| Thiết bị | `user_device`, `credential_key` | Passkey WebAuthn và device key dùng chung bảng |
| Phiên | `auth_session` | Metadata bền vững. Refresh token KHÔNG lưu ở đây |
| Phân quyền | `application`, `role`, `permission`, `role_permission`, `user_role`, `role_assignment_request`, `staff_group_role_mapping` | `user_role.scope` jsonb chứa phạm vi ABAC |

**PII:** email và SĐT lưu `value_enc` (AES-256-GCM, DEK theo bảng, KEK ở Vault) và `value_hash` (HMAC-SHA256, blind index chỉ tìm khớp chính xác). Chuẩn hoá trước khi băm: email viết thường, SĐT về E.164.

**Ẩn danh hoá:** khi nhận `customer.pii.erased.v1`, `identity-admin` đặt `value_enc` và `value_hash` về NULL, `status = DELETED`, xoá credential, liên kết IdP, khoá thiết bị, thu hồi toàn bộ phiên. Không `DELETE` dòng `user_account` (giữ khoá cho audit).

**Retention:** IP và user_agent trong `auth_session` ẩn danh sau 12 tháng. Audit sự kiện đăng nhập nằm ở BC-21.

**Kích thước ước lượng:** `user_account` 10 triệu dòng khoảng 1 GB. `user_identifier` khoảng 3 GB. `auth_session` 20–30 triệu dòng khoảng 7 GB, dưới ngưỡng 50 triệu của P-05. Nếu vượt thì partition theo tháng.

**Migration:** Flyway CLI, thư mục `db/migration/identity/`, lịch sử `flyway_schema_history_identity`, tên `V202610192100__identity_init_model.sql`. Cần có trước trong PG-IDENTITY: schema `platform`, hàm `platform.gen_uuid_v7()`, bảng `platform.outbox` (baseline §4.1).

### 4.2 Redis Identity (khuyến nghị instance riêng)

Tách khỏi Redis seat-hold và hàng đợi ảo của lõi vé, để đợt tăng tải lúc mở bán ở lõi không làm chậm đăng nhập. Chi phí hạ tầng cần xác nhận cùng OQ-01.

| Key | Kiểu | TTL | Nội dung |
|---|---|---|---|
| `idn:sess:{sid}` | hash | hết hạn tuyệt đối của phiên | user, tenant, kênh, thiết bị, amr, family |
| `idn:rt:{family}` | hash | 30 ngày trượt | `cur_hash`, `prev_hash`, `rotated_at`. Xoay vòng bằng Lua CAS |
| `idn:usess:{uid}` | set | theo phiên | Danh sách sid, giới hạn 5 phiên, logout-all |
| `idn:deny:jti:{jti}` | string | 15 phút | Thu hồi một token |
| `idn:deny:sid:{sid}` | string | 15 phút | Thu hồi cả phiên |
| `idn:deny:uid:{uid}` | string | 15 phút | Mốc epoch giây: token có `iat <= mốc` bị từ chối |
| `idn:mfa:{mfaToken}` | hash | 5 phút | Trạng thái đăng nhập đang chờ MFA |
| `idn:devtrust:{uid}` | hash | 180 ngày | Thiết bị được ghi nhớ: field SHA-256 của device trust token, giá trị là hạn (epoch giây). Tối đa 10 |
| `idn:otp:{purpose}:{idHash}` | hash | 5 phút | hash OTP, số lần thử |
| `idn:otp:cd:{idHash}` | string | 60 giây | Cooldown gửi lại |
| `idn:rl:{scope}:{key}` | token bucket | theo cửa sổ | Rate limit theo IP, tài khoản, SĐT, thiết bị |
| `idn:lock:{uid}` | string | 15 phút | Khoá đăng nhập sau 5 lần sai |
| `idn:chal:{id}` | string | 2 phút | Challenge WebAuthn hoặc device key, dùng một lần |
| `idn:oidc:{state}` | hash | 10 phút | state, nonce, PKCE verifier |
| `idn:socialnonce:{sha256}` | string | 5 phút | Nonce server cấp cho SDK Google/Apple, dùng một lần |
| `idn:socialticket:{sha256}` | string | 10 phút | Danh tính mạng xã hội đã xác minh chờ liên kết (`provider|issuer|subject|emailVerified|email`), dùng một lần |
| `idn:pstate:{sha256}` | string | 10 phút | Lượt đăng nhập webview đối tác chờ code (`nonce|verifier|kênh`), dùng một lần |
| `idn:pticket:{sha256}` | string | 10 phút | Người dùng đối tác mới chờ đồng ý điều khoản (`kênh|issuer|subject|SĐT`), dùng một lần |
| `idn:stepup:{challengeId}` | hash | 2 phút | Challenge xác nhận giao dịch: `sub`, `sid`, `txn_hash`, mức yêu cầu, nonce. Dùng một lần (giai đoạn ví) |
| `idn:pin:fail:{uid}` | string | 15 phút trượt | Bộ đếm PIN sai (giai đoạn ví) |
| `idn:otp:lock:{idHash}` | string | 30 phút | Khoá xác thực OTP sau 3 lần sai (BR-100) |

**Mất Redis hoàn toàn:** người dùng phải đăng nhập lại (refresh token không khôi phục được). Giảm thiểu: Sentinel, AOF `everysec`, và bảo vệ chống login storm sau sự cố (rate limit + hàng đợi ở bước login). Vì ghi refresh chỉ khoảng 55–110/s ở mục tiêu 1 triệu DAU, nếu muốn có thể đảo ngược: PG làm nguồn chính, Redis làm cache. Chưa cần ở MVP.

---

## 5. Token và phiên

### 5.1 Access token (JWT ES256, 15 phút)

| Claim | Khách hàng | Nhân viên | Ghi chú |
|---|---|---|---|
| `iss` | `https://<host>/t/ticket-customer` | `https://<host>/t/ticket-staff` | Theo tenant |
| `sub` | user id | user id | = `identity.user_account.id` |
| `aud` | `ticket-platform` | `ticket-platform` | |
| `jti`, `sid` | có | có | |
| `chn` | `WEB`, `APP`, `MOMO`... | `POS`, `BO` | Gateway đặt `X-Channel-Id` |
| `amr` | `pwd`, `otp`, `passkey`, `devkey`, `fed` | thêm `mfa` | |
| `acr` | `1`, `2`, `3` | `2` (có MFA) | Độ mạnh xác thực của phiên: 1 một yếu tố, 2 hai yếu tố hoặc passkey, 3 khoá gắn thiết bị có xác minh sinh trắc. **Không phải mức KYC** |
| `auth_time` | có | có | Thời điểm xác thực gần nhất. Dùng cho yêu cầu "đã xác thực trong N phút" |
| `scope` | `booking:self`... | | Webview đối tác chỉ `booking:self` |
| `roles`, `perms` | không | có | Chỉ nhúng cho nhân viên, vài chục permission |
| `attrs` | không | `{branchIds, counterIds, routeIds, applications}` | Gateway đặt `X-Branch-Id`. `applications` chỉ có ở người giữ `APP_ACCESS_MANAGER` |

Khách hàng không nhúng permission: quyền của hành khách gần như cố định, và token của 10 triệu người cần nhỏ.

Ghi chú cài đặt: `acr` là chuỗi `"1"|"2"|"3"`; token không có claim `tenant` hay `channel` (tenant lấy từ `iss`, kênh là `chn`); `aud` luôn là `ticket-platform`. Chỉ token realm `STAFF` có `roles` (mảng mã vai trò), `perms` (mảng permission, đã sắp xếp) và `attrs` (object, khoá là tên khoá phạm vi trong `user_role.scope`, ví dụ `{"branchIds":["HNI"]}`, giá trị luôn là mảng chuỗi; token của người giữ `APP_ACCESS_MANAGER` có `attrs.applications`, có thể chứa `"*"` = mọi app trừ `identity`; đây là bản gộp, quyền cấp/duyệt vẫn kiểm theo từng vai trò trong DB). Mã trong `perms` mang tiền tố application (`<app>.<resource>.<action>`), và `roles`/`perms`/`attrs` gộp mọi application; service của một application muốn quyền riêng của mình thì gọi `GET /api/v1/me/authz?app=` (mục 8.1). Khi `perms` vượt 200 mục, `RbacStaffClaimsAdapter` vẫn cấp đủ nhưng log WARN (chỉ `userId` và số lượng) để biết token đang phình.

### 5.2 Refresh token và xoay vòng

- Opaque, 30 ngày trượt, lưu băm ở `idn:rt:{family}`.
- Web: cookie `HttpOnly; Secure; SameSite=Strict`. Mobile: Keychain hoặc Keystore.
- **Xoay vòng bằng Lua (nguyên tử):**
  - Khớp `cur_hash`: đặt `prev_hash = cur_hash`, `cur_hash = mới`, trả OK.
  - Khớp `prev_hash` trong **cửa sổ ân hạn 10 giây** (mạng chập chờn, phản hồi bị mất): xoay vòng lần nữa, trả OK.
  - Khớp `prev_hash` quá cửa sổ, hoặc không khớp gì: **phát hiện dùng lại**, thu hồi họ token, đưa `sid` vào denylist, phát `identity.auth.token_reuse_detected.v1`, cảnh báo chủ tài khoản.
- Client phải **single-flight** khi refresh (một request tại một thời điểm), nếu không hai request song song sẽ tự gây ra cảnh báo giả.

### 5.3 Thu hồi

| Tình huống | Hành động | Hiệu lực |
|---|---|---|
| Logout một thiết bị | Xoá `sess`, `rt`; denylist `sid` | Tức thời trên route nhạy cảm, tối đa 15 phút ở route thường |
| Logout-all, đổi mật khẩu, nghi đánh cắp | Denylist `uid` (mốc `nbf`) + xoá mọi `sid` | Như trên |
| Vô hiệu tài khoản nhân viên | Như logout-all | **≤ 60 giây** vì backoffice luôn kiểm tra denylist |
| Quá 5 phiên | Thu hồi phiên cũ nhất, `revoke_reason = SESSION_LIMIT` | |

Giá trị `idn:deny:uid:{uid}` là epoch giây lúc thu hồi; gateway từ chối token có `iat <= mốc`. Mốc chỉ tiến lên và được đặt cả khi người dùng không còn phiên nào.

Gateway chỉ gọi MGET denylist cho **route nhạy cảm** (thanh toán, hoàn tiền, đổi thông tin) và **toàn bộ backoffice**, đúng baseline §13.1. Route đọc thông thường không chạm Redis, nên 15k RPS không phát sinh thêm tải.

### 5.4 Xoay khoá ký

| Trạng thái | Trong JWKS? | Dùng để ký? | Điều kiện chuyển |
|---|---|---|---|
| `PENDING` | Có | Không | Publish trước ≥ **10 phút** (bằng TTL cache JWKS) rồi mới chuyển ACTIVE |
| `ACTIVE` | Có | Có | Mỗi tenant đúng 1 khoá ACTIVE |
| `VERIFY_ONLY` | Có | Không | Giữ ≥ **25 phút** sau lần ký cuối (15 phút TTL token + 10 phút cache) |
| `RETIRED` | Không | Không | |

Private key không nằm trong DB: `private_key_ref` trỏ Vault. Vault phải sẵn sàng trước Sprint 3 (Q-11).

### 5.5 Assertion xác nhận giao dịch (chuẩn bị cho ví)

Token đăng nhập chỉ nói "người này đã đăng nhập". Với giao dịch tiền cần thêm bằng chứng "người này đồng ý **đúng giao dịch này**". Đây là assertion riêng, ngắn hạn, gắn với nội dung giao dịch.

| Claim | Giá trị | Ghi chú |
|---|---|---|
| `iss`, `sub`, `sid` | như token đăng nhập | Cùng khoá ký và JWKS của realm |
| `aud` | `payment` (hoặc `wallet`) | Không dùng lại được ở service khác |
| `txn_hash` | SHA-256 của nội dung giao dịch chuẩn hoá (số tiền, nguồn tiền, người nhận, mã tham chiếu) | Payment tính lại và so khớp, lệch thì từ chối |
| `acr` | `2` hoặc `3` | Mức thực sự đạt được ở lần xác nhận này |
| `amr` | `pin`, `devkey`, `passkey`, `otp` | |
| `dev` | `user_device_id` | Để ví kiểm tra thiết bị đã gắn |
| `exp` | 120 giây | |
| `jti` | duy nhất | Payment lưu `jti` đã dùng, chỉ nhận một lần |

Nguyên tắc: **ví hoặc payment quyết định mức cần thiết** (theo số tiền, mức KYC, rủi ro, quy định). Identity chỉ thực thi mức được yêu cầu và chứng thực kết quả. Ngưỡng số tiền không nằm trong Identity.

Thiết bị gắn khoá phải thoả: khoá nằm trong Secure Enclave hoặc Keystore, ký challenge cần xác minh người dùng (sinh trắc hoặc mã máy), và nội dung giao dịch hiển thị trên màn hình chính là nội dung được băm (người dùng ký đúng cái mình thấy).

---

## 6. Policy theo tenant (YAML, versioned)

Lưu ở `tenant_policy`, nạp bản `ACTIVE`, cache Caffeine 60 giây. Ngưỡng tiền và số liệu nghiệp vụ lấy từ tham số hệ thống BC-20, không hard-code ở đây.

```yaml
# tenant: ticket-customer
version: 1
password:
  minLength: 10
  algorithm: ARGON2ID
  paramsVersion: 1          # tăng khi nâng tham số. Login sẽ rehash nếu thấp hơn
  checkBreached: true
lockout:
  maxFailures: 5            # sai 5 lần
  lockDuration: 15m         # khoá 15 phút, gửi cảnh báo cho chủ tài khoản
  notifyOwner: true
token:
  accessTtl: 15m
  refreshTtl: 30d
  reuseGrace: 10s
session:
  maxActivePerUser: 5
mfa:
  mode: RISK_BASED
  triggers: [NEW_DEVICE, GEO_VELOCITY, SENSITIVE_ACTION]
  sensitiveActions: [CHANGE_PHONE, CHANGE_EMAIL, REFUND_HIGH_VALUE]   # ngưỡng lấy từ tham số hệ thống
  factors: [SMS, EMAIL, TOTP, PASSKEY, DEVICE_KEY]
registration:
  requiredIdentifier: PHONE # BR-099: SĐT VN đã xác thực OTP là định danh chính, email tuỳ chọn
  verifyBeforeFirstHold: true   # tài khoản tạo từ social phải xác thực SĐT trước khi giữ chỗ
  guestCheckout: true       # khách vãng lai vẫn mua được, không cần tài khoản
otp:
  length: 6
  ttl: 5m
  maxAttempts: 3            # BR-100: sai 3 lần thì khoá
  lockDuration: 30m         # khoá xác thực 30 phút cho định danh đó
  resendCooldown: 60s
  maxPerIdentifierPerHour: 5
  maxPerIpPerHour: 20
federation:
  providers: [GOOGLE, APPLE, FACEBOOK, VNEID]
  linkOnlyIfEmailVerifiedBothSides: true
partnerChannels:            # đăng nhập từ webview đối tác (EP-08-F-002, 2b)
  MOMO:   { scopes: [booking:self] }
  GPBANK: { scopes: [booking:self] }
# --- Khối dưới đây chỉ bật ở giai đoạn ví (feature flag). Ngưỡng số tiền KHÔNG đặt ở đây. ---
pin:
  enabled: false
  length: 6
  maxFailures: 5
  lockDuration: 30m
  forbidSimplePatterns: true     # 123456, 000000, ngày sinh...
stepUp:
  enabled: false
  assertionTtl: 120s
  tiers:                         # payment/ví chọn tier theo số tiền, KYC, rủi ro. Identity chỉ thực thi
    T1: { accept: [PIN, DEVICE_KEY, PASSKEY] }
    T2: { accept: [DEVICE_KEY, PASSKEY], requireUserVerification: true, requireBoundDevice: true }
  sensitiveActions: [LINK_PAYMENT_SOURCE, UNLINK_PAYMENT_SOURCE, CHANGE_PIN, CHANGE_PHONE, WITHDRAW_TO_BANK]
deviceBinding:
  enabled: false
  maxBoundDevicesPerUser: 3
  newDeviceCooldown: 24h         # phát sự kiện để ví hạ hạn mức, Identity không tự quyết hạn mức
```

```yaml
# tenant: ticket-staff
version: 1
token:
  accessTtl: 15m
session:
  idleTtl: 30m
  absoluteTtl: 8h           # BR-101: phiên backoffice và POS hết hạn sau 8 giờ hoặc khi chốt ca
  closeOnShiftClose: [POS]  # nhận pos.shift.closed.v1 thì thu hồi phiên POS của ca đó
  maxActivePerUser: 3
sso:
  provider: AUTHENTIK
  requireAmr: [mfa]         # authentik phải xác nhận đã MFA
  jitProvision: true
  groupClaim: groups
password:
  enabled: false            # đăng nhập mã NV + mật khẩu song song SSO; seed không khai (mặc định tắt), máy dev bật bằng deploy/local/enable-staff-password.sh
roles:
  sensitive: [REFUND_APPROVER, OPS_MANAGER, SYSTEM_ADMIN]   # cần duyệt bốn mắt, không tự cấp qua group
  fourEyesApproval: true
  mfaSetupDeadline: 7d
lifecycle:
  disableAfterInactive: 90d
  recertifyEvery: 6m
  revokeSessionsOnDisableWithin: 60s
stepUp:
  actions: [REFUND_APPROVE, OPS_RUN_CANCEL, USER_ADMIN]
  maxAge: 10m               # phải xác thực lại trong 10 phút gần nhất
```

---

## 7. Luồng xác thực

### 7.1 Khách hàng: mật khẩu và MFA theo rủi ro

```mermaid
sequenceDiagram
    autonumber
    participant C as Client
    participant G as api-gateway
    participant A as identity-auth
    participant R as Redis Identity
    participant P as PG-IDENTITY
    participant N as notification-service

    C->>G: POST /api/v1/auth/login kem identifier, password, deviceId
    G->>A: forward
    A->>R: Kiem tra rate limit va khoa tai khoan
    A->>P: Tra user_identifier bang blind index
    A->>A: Verify Argon2id tren pool rieng, rehash neu params_version cu
    A->>A: Danh gia rui ro theo policy - thiet bi moi, dia ly, kenh
    alt Can MFA
        A->>R: Luu mfa_token TTL 5 phut
        A->>N: Gui OTP qua SMS hoac email
        A-->>C: 202 mfaRequired kem mfaToken va danh sach phuong thuc
        C->>G: POST /api/v1/auth/mfa/verify
        G->>A: forward
        A->>R: Kiem tra hash OTP va so lan thu
    end
    A->>P: Ghi auth_session va cap nhat user_device
    A->>R: Tao sess, rt family, them vao usess
    A->>P: Ghi outbox identity.auth.login_succeeded.v1
    A-->>C: 200 accessToken 15 phut va refreshToken 30 ngay
```

### 7.2 Xoay vòng refresh token

```mermaid
sequenceDiagram
    autonumber
    participant C as Client
    participant G as api-gateway
    participant T as identity-token
    participant R as Redis Identity

    C->>G: POST /api/v1/auth/refresh kem refreshToken
    G->>T: forward
    T->>R: Lua xoay vong tren rt family
    alt Khop token hien tai
        R-->>T: OK da xoay vong
        T-->>C: accessToken moi va refreshToken moi
    else Khop token truoc trong 10 giay an han
        R-->>T: OK xoay vong lan nua
        T-->>C: accessToken moi va refreshToken moi
    else Dung lai token cu qua an han
        R-->>T: REUSE_DETECTED
        T->>R: Them sid vao denylist va xoa family
        T->>T: Ghi outbox identity.auth.token_reuse_detected.v1
        T-->>C: 401 IDN-4012
    end
```

### 7.3 Đăng nhập sinh trắc (FaceID, vân tay) bằng khóa gắn thiết bị

Server **không nhận** dữ liệu khuôn mặt hay vân tay. Sinh trắc chỉ mở khóa private key trong Secure Enclave (iOS) hoặc Keystore (Android).

```mermaid
sequenceDiagram
    autonumber
    participant C as App
    participant G as api-gateway
    participant A as identity-auth
    participant R as Redis Identity
    participant P as PG-IDENTITY

    Note over C,P: Dang ky mot lan sau khi da dang nhap - app tao cap khoa, gui public key
    C->>G: POST /api/v1/auth/device-key/challenge
    G->>A: forward
    A->>R: Tao challenge TTL 2 phut, dung mot lan
    A-->>C: challenge
    C->>C: FaceID hoac van tay mo khoa private key, ky challenge
    C->>G: POST /api/v1/auth/device-key/login kem credentialId va signature
    G->>A: forward
    A->>R: Lay va xoa challenge
    A->>P: Lay public_key, kiem tra thiet bi con ACTIVE
    A->>A: Verify chu ky - khoa thiet bi khong co bo dem, sign_count chi cho passkey WebAuthn
    A->>P: Cap nhat last_used_at, ghi auth_session
    A-->>C: 200 token voi amr devkey
```

Web dùng passkey WebAuthn (thư viện `webauthn4j`). Đường đi giống hệt, khác ở định dạng challenge và phản hồi.

### 7.4 Nhân viên: SSO qua authentik

```mermaid
sequenceDiagram
    autonumber
    participant B as Backoffice SPA
    participant G as api-gateway
    participant S as identity-admin
    participant K as authentik
    participant E as Entra ID
    participant P as PG-IDENTITY

    B->>G: GET /backoffice/v1/auth/sso/login
    G->>S: forward
    S->>S: Tao state, nonce, PKCE verifier, luu Redis
    S-->>B: 302 sang authentik
    B->>K: Authorization Code + PKCE
    K->>E: Federate dang nhap va MFA
    E-->>K: Xac thuc xong
    K-->>B: 302 ve callback kem code
    B->>G: GET /backoffice/v1/auth/sso/callback
    G->>S: forward
    S->>K: Doi code lay id_token qua back-channel
    S->>S: Verify id_token, kiem tra amr co mfa
    S->>P: JIT tao user_account va federated_identity neu lan dau
    S->>P: Map group sang role, vai tro nhay cam khong tu cap
    S-->>B: Session cookie HttpOnly va accessToken 15 phut
```

Quy tắc phân quyền khi SSO:
- Group chỉ tự cấp được vai trò **không nhạy cảm và không cần phạm vi** (`is_auto_grant`). Vai trò quầy cần `branchId` nên do admin gán, hệ thống trả `IDN-4221 SCOPE_REQUIRED` nếu thiếu.
- Vai trò nhạy cảm đi qua `role_assignment_request`, cần admin thứ hai duyệt, trạng thái `PENDING_MFA` cho tới khi người dùng có `amr=mfa`.
- Nhân viên nghỉ việc: authentik vô hiệu tài khoản, gửi back-channel logout, Identity thu hồi phiên. Job đêm đối chiếu lại danh sách để bắt trường hợp mất sự kiện.

### 7.5 Quy tắc liên kết tài khoản social

| Tình huống | Xử lý |
|---|---|
| IdP trả email đã xác thực, trùng email đã xác thực của tài khoản có sẵn | Liên kết sau khi xác nhận lại bằng một yếu tố đang có (OTP hoặc mật khẩu) |
| IdP trả email **chưa** xác thực | Không liên kết tự động. Tạo tài khoản mới hoặc yêu cầu xác thực email |
| Apple "Hide My Email" | Dùng `sub` làm khoá. Email relay xem như đã xác thực nhưng không dùng để gộp |
| Đã có Google/Facebook trên iOS | App Store yêu cầu thêm Sign in with Apple |
| VNeID | Lưu liên kết ở `federated_identity`. Mức KYC do BC-08 quản lý |

### 7.6 Xác nhận giao dịch gắn nội dung (giai đoạn ví)

Dùng khi thanh toán bằng ví, nạp tiền, liên kết hoặc gỡ nguồn tiền, rút tiền. Chưa bật ở MVP nhưng hợp đồng được chốt sớm để payment và app không phải đổi sau.

```mermaid
sequenceDiagram
    autonumber
    participant C as App
    participant Y as payment-service hoac vi
    participant A as identity-auth
    participant R as Redis Identity

    C->>Y: POST tao giao dich - so tien, nguon tien, nguoi nhan
    Y->>Y: Quyet dinh tier theo so tien, KYC, rui ro
    Y->>A: POST /internal/v1/stepup/challenges - sub, sid, txnHash, tier
    A->>R: Luu challenge TTL 2 phut, dung mot lan
    A-->>Y: challengeId, nonce, cac phuong thuc duoc chap nhan
    Y-->>C: 403 IDN-4033 STEP_UP_REQUIRED kem challengeId, nonce, noi dung can ky
    C->>C: Hien thi dung noi dung giao dich, nguoi dung xac nhan bang PIN hoac FaceID
    C->>A: POST /api/v1/auth/step-up/verify - challengeId, PIN hoac chu ky tren nonce va txnHash
    A->>R: Lay va xoa challenge
    A->>A: Kiem tra thiet bi con ACTIVE, verify chu ky (sign_count chi voi passkey), hoac PIN va gioi han thu
    A-->>C: assertion JWT 120 giay, aud payment
    C->>Y: POST xac nhan giao dich kem assertion
    Y->>Y: Verify JWKS, so khop txn_hash, jti chua dung, acr dat tier
    Y-->>C: Ket qua
```

- Ví và payment **không bao giờ nhận PIN hay dữ liệu sinh trắc**. Chúng chỉ nhận assertion.
- Mất mạng giữa bước 11 và 12: client gọi lại bước 11 với cùng `Idempotency-Key`. Assertion hết hạn thì xin challenge mới. Payment idempotent theo giao dịch nên không trừ tiền hai lần.
- Redis lỗi thì không tạo được challenge: giao dịch tiền bị từ chối (`IDN-5031`, fail-closed).

---

## 8. API

Theo 05-TECHSTACK §4: tiền tố `/api/v1`, header `Idempotency-Key`, `X-Channel-Id`, `X-Correlation-Id`, lỗi problem+json.

### 8.1 Công khai (qua gateway)

| Phương thức, đường dẫn | Mục đích | Deployment |
|---|---|---|
| `POST /api/v1/auth/register` | Đăng ký bằng SĐT + (`otp` hoặc `registrationTicket`, đúng một trong hai) + danh sách consent. 201; `IDN-4091` nếu SĐT đã có tài khoản; `IDN-4223` nếu thiếu consent bắt buộc hoặc sai phiên bản văn bản; `IDN-4016` nếu vé sai hoặc hết hạn | auth |
| `POST /api/v1/auth/login` | Mật khẩu. Trả 200 hoặc 202 (cần MFA) | auth |
| `POST /api/v1/auth/mfa/verify` | Hoàn tất MFA | auth |
| `POST /api/v1/auth/otp/send`, `/otp/verify` | Gửi OTP; `/otp/verify` chỉ đăng nhập tài khoản có sẵn. SĐT chưa đăng ký thì trả `IDN-4042` kèm `registrationTicket` (dùng một lần, 10 phút, gắn với SĐT đó) để client gọi `/register` mà không phải xin OTP thứ hai | auth |
| `GET /api/v1/auth/social/{provider}/authorize` | Bắt đầu OIDC (web). **Chưa làm** (`TODO(social-web)`) | auth |
| `POST /api/v1/auth/social/nonce` | Nonce dùng một lần (5 phút) cho SDK | auth |
| `POST /api/v1/auth/social/{provider}/exchange` | App gửi `{idToken, nonce, channel, deviceRef}` lấy từ SDK (`google`, `apple`). Đã liên kết thì 200 kèm token; chưa liên kết thì `IDN-4043` kèm `socialTicket` | auth |
| `POST /api/v1/auth/social/complete` | `{socialTicket, phone, otp, consents?, channel, deviceRef}`: OTP chứng minh SĐT; SĐT có tài khoản thì liên kết, chưa có thì đăng ký (cần consent) | auth |
| `POST /api/v1/auth/passkey/register/options`, `/verify` | Đăng ký passkey (web) | auth |
| `POST /api/v1/auth/passkey/login/options`, `/verify` | Đăng nhập passkey | auth |
| `POST /api/v1/auth/device-key/register/challenge`, `/register`, `/challenge`, `/login` | Khóa gắn thiết bị (mobile). `register/challenge` và `register` cần token đã qua OTP trong 10 phút; `challenge` và `login` không cần token | auth |
| `GET /api/v1/me/authz?app=<code>` | Nhân viên xem quyền hiện hành của mình trong một application (`app` bắt buộc, thiếu thì 422 `IDN-4222`). Trả `{application, roles[], permissions[], scope}` chỉ gồm vai trò ACTIVE của application đó (permission hợp, sắp xếp; scope gộp theo khoá). Đọc DB nên mới hơn claim token. Token không thuộc realm `ticket-staff` thì 403 `IDN-4031`. `Cache-Control: no-store` | auth |
| `GET /api/v1/me/staff-profile` | Nhân viên đọc hồ sơ của chính mình: `{userId, employeeCode, displayName}` (tên đã giải mã, qua `StaffRefPort`). Tên là PII nên không nhúng vào access token; console gọi endpoint này để hiển thị tên. Token không thuộc realm `ticket-staff` thì 403 `IDN-4031`; chưa có `staff_profile` thì 404 `IDN-4041`. `Cache-Control: no-store` | auth |
| `GET /api/v1/me/devices`, `DELETE /api/v1/me/devices/{id}` | Thiết bị gắn khoá của tôi; gỡ thì thu hồi khoá và phiên của thiết bị | auth |
| `GET /api/v1/auth/partner-oidc/{channel}/authorize` | 302 sang OIDC của đối tác (state, nonce, PKCE) | auth |
| `POST /api/v1/auth/partner-oidc/{channel}/callback` | `{code, state, deviceRef?}` từ SPA trong webview; token trong body, scope `booking:self`. Người dùng mới: `IDN-4223` kèm `partnerTicket` | auth |
| `POST /api/v1/auth/partner-oidc/{channel}/register` | `{partnerTicket, consents, deviceRef?}`: đăng ký người dùng đối tác lần đầu | auth |
| `POST /api/v1/auth/step-up/verify` | Hoàn tất xác nhận giao dịch, trả assertion (giai đoạn ví) | auth |
| `PUT /api/v1/me/pin` | Đặt hoặc đổi PIN thanh toán, yêu cầu step-up (giai đoạn ví) | auth |
| `POST /api/v1/auth/password/forgot`, `/reset` | Quên mật khẩu | auth |
| `POST /api/v1/auth/refresh` | Xoay vòng token | token |
| `POST /api/v1/auth/logout`, `/logout-all` | Đăng xuất | token |
| `GET /api/v1/me/sessions`, `DELETE /api/v1/me/sessions/{sid}` | "Thiết bị của tôi" | token |
| `PUT /api/v1/me/password`, `POST /api/v1/me/identifiers` (cùng `/otp` để xin mã cho giá trị mới), `POST /api/v1/me/federated/{provider}` | Quản lý tài khoản (yêu cầu step-up MFA; đổi định danh dùng `auth_time` ≤ 10 phút) | auth |
| `GET /t/{tenant}/.well-known/jwks.json` | JWKS cho gateway và `platform-security` | token |

### 8.2 Backoffice và quản trị

| Phương thức, đường dẫn | Mục đích |
|---|---|
| `GET /backoffice/v1/auth/sso/login`, `/sso/callback` | SSO nhân viên |
| `POST /backoffice/v1/auth/step-up` | Xác thực lại cho thao tác nhạy cảm |
| `POST /backoffice/v1/auth/login` | Đăng nhập mã NV + mật khẩu (khi policy bật `password.enabled`), trả `TokenPair` |
| `POST /backoffice/v1/auth/step-up/password` | Xác thực lại bằng mật khẩu cho phiên đăng nhập bằng mật khẩu, trả `TokenPair` |
| `GET`, `POST /api/v1/admin/users` | Tìm kiếm (lọc `status`, `roleCode`, `app`, `ssoLinked`), tạo trước (pre-provision) nhân viên; lần SSO đầu khớp theo mã nhân viên |
| `GET /api/v1/admin/users/{id}`, `GET`/`DELETE /api/v1/admin/users/{id}/sessions[/{sid}]` | Chi tiết nhân viên; xem và thu hồi phiên |
| `GET`, `POST /api/v1/admin/permissions`, `PATCH`/`DELETE .../{code}` | Danh mục mã quyền |
| `GET`, `POST /api/v1/admin/roles`, `GET`/`PUT .../{code}`, `POST .../{code}/archive` | Vai trò (tạo, sửa tập quyền, lưu trữ) |
| `GET /api/v1/admin/role-assignments?status=&userId=&limit=` | Hàng chờ duyệt (PENDING) và lịch sử yêu cầu gán |
| `PUT /api/v1/admin/users/{id}/roles` | Gán vai trò kèm phạm vi (SRS F-007) |
| `POST /api/v1/admin/users/{id}/disable`, `/enable` | Vô hiệu hoá, thu hồi phiên ≤ 60 giây |
| `GET /api/v1/admin/applications` | Application (ACTIVE) người gọi gán hoặc duyệt được vai trò |
| `GET /api/v1/admin/role-matrix?app=`, `POST /api/v1/admin/users/{id}/simulate` | Ma trận vai trò x permission (chỉ application người gọi gán được, `app` lọc theo một application), mô phỏng "làm được X không" |
| `POST /api/v1/admin/role-assignments/{id}/approve`, `/reject` | Duyệt bốn mắt |
| `GET /api/v1/admin/role-recertifications`, `POST /api/v1/admin/users/{id}/roles/{roleCode}/recertify` | Vai trò nhạy cảm quá hạn rà soát 6 tháng; xác nhận vai trò vẫn cần (BR-242) |
| `GET /api/v1/admin/policies/{tenant}`, `GET .../versions`, `GET .../versions/{v}`, `POST .../versions`, `POST .../versions/{v}/approve`, `/reject` | Quản lý policy theo version, duyệt bốn mắt: đề xuất bản nháp (`{yaml, expectedVersion}`), người thứ hai duyệt hoặc từ chối (cần step-up) |
| `GET /api/v1/admin/signing-keys/{tenant}`, `POST /api/v1/admin/signing-keys/rotate` | Xem khoá ký của realm; khởi động xoay khoá (`{tenant}`, khoá mới PENDING, job kích hoạt sau thời gian chờ cache JWKS) |

### 8.3 Nội bộ (`/internal/v1`, mTLS, không ra Nginx)

| Đường dẫn | Mục đích |
|---|---|
| `POST /internal/v1/sessions/{sid}/revoke` | Thu hồi từ fraud hoặc vận hành |
| `POST /internal/v1/tokens/introspect` | Phương án dự phòng khi gateway không verify được |
| `GET /internal/v1/users/{id}/authz-context` | Vai trò, permission, phạm vi hiện hành |
| `POST /internal/v1/customers/lookup`, `/status`, `GET /internal/v1/customers/{id}`, `POST .../{id}/disable`, `/enable` | **Chỉ cho customer-service**, chỉ tài khoản khách: tra theo SĐT, trạng thái theo lô, chi tiết đã che SĐT/email, vô hiệu/kích hoạt thay mặt nhân viên CSKH |
| `GET /internal/v1/users/{id}/contacts` | SĐT và email giải mã, **chỉ cho customer-service**, mTLS theo danh tính service, giới hạn tốc độ, audit mọi lần gọi |
| `POST /internal/v1/stepup/challenges` | payment hoặc ví xin challenge gắn giao dịch (giai đoạn ví) |
| `GET /internal/v1/users/{id}/devices/{deviceId}/binding` | Thiết bị đã gắn khoá chưa, từ lúc nào, đã xác minh sinh trắc chưa (giai đoạn ví) |

### 8.4 Mã lỗi (định dạng `<PREFIX>-<HTTP><SEQ>`)

| Mã | HTTP | Ý nghĩa |
|---|---|---|
| `IDN-4011` | 401 | Sai thông tin đăng nhập (không nói rõ sai tên hay mật khẩu) |
| `IDN-4012` | 401 | Refresh token không hợp lệ, hết hạn hoặc bị dùng lại |
| `IDN-4013` | 401 | Phiên đã bị thu hồi |
| `IDN-4031` | 403 | Thiếu permission hoặc ngoài phạm vi ABAC |
| `IDN-4032` | 403 | Vai trò nhạy cảm cần MFA |
| `IDN-4015` | 401 | OTP sai hoặc hết hạn |
| `IDN-4016` | 401 | Vé đăng ký sai, hết hạn hoặc đã dùng |
| `IDN-4041` | 404 | Không tìm thấy dữ liệu |
| `IDN-4042` | 404 | SĐT chưa đăng ký tài khoản (đăng nhập OTP) |
| `IDN-4043` | 404 | Tài khoản mạng xã hội chưa liên kết, kèm `socialTicket`: xác thực SĐT rồi gọi `/auth/social/complete` |
| `IDN-4091` | 409 | Định danh đã tồn tại |
| `IDN-4093` | 409 | Dữ liệu đang được sử dụng (xoá mã quyền còn trong vai trò, lưu trữ vai trò còn người giữ, gỡ quản trị viên cuối cùng) |
| `IDN-4092` | 409 | Dữ liệu đã được người khác thay đổi (vd đề xuất policy với `expectedVersion` cũ, đã có bản chờ duyệt, hoặc policy đã đổi kể từ lúc đề xuất) |
| `IDN-4222` | 422 | Dữ liệu không hợp lệ (gồm mã consent lạ, trùng, quá 20 mục) |
| `IDN-4223` | 422 | Thiếu consent bắt buộc hoặc sai phiên bản văn bản hiện hành |
| `IDN-4221` | 422 | `SCOPE_REQUIRED`: vai trò cần phạm vi nhưng không khai |
| `IDN-4014` | 401 | Xác nhận giao dịch sai (PIN hoặc chữ ký không hợp lệ) |
| `IDN-4033` | 403 | `STEP_UP_REQUIRED`: cần xác nhận giao dịch (kèm `challengeId`) |
| `IDN-4034` | 403 | `REAUTH_REQUIRED`: thao tác nhạy cảm cần đăng nhập lại (lần xác thực gần nhất quá 10 phút) |
| `IDN-4101` | 410 | Challenge đã dùng hoặc hết hạn |
| `IDN-4231` | 423 | Tài khoản đang bị khoá do sai mật khẩu |
| `IDN-4232` | 423 | PIN thanh toán bị khoá |
| `IDN-4233` | 423 | Xác thực OTP bị khoá 30 phút sau 3 lần sai (BR-100) |
| `IDN-4291` | 429 | Vượt giới hạn (kèm `Retry-After`) |
| `IDN-5001` | 500 | Lỗi không lường trước (không lộ chi tiết) |
| `IDN-5031` | 503 | Redis hoặc dịch vụ phụ thuộc không sẵn sàng (fail-closed) |

---

## 9. Sự kiện và tích hợp

Topic theo mẫu `<miền>.<thực thể>.<sự kiện>.v1`, CloudEvents, JSON Schema, tương thích `BACKWARD`. Tên này là topic logic lưu ở `platform.outbox.topic` (khớp `ck_outbox_topic`); topic thật trên Kafka có tiền tố môi trường `<env>.<miền>.<thực thể>.<sự kiện>.v<N>`, do `OutboxRelay` ghép bằng `Topics.qualified` theo `identity.env` (biến `IDENTITY_ENV`, chữ thường và số, mặc định `local`). Consumer phải subscribe topic có tiền tố.

| Topic | Producer | Consumer | Mục đích |
|---|---|---|---|
| `identity.user.registered.v1` | identity-auth | customer-service (BC-08) | Tạo hồ sơ hành khách, giữ `user_ref`, ghi consent. **Không chứa PII** (mục 2.3) |
| `identity.user.contact_changed.v1` | identity-auth | customer-service | Đổi SĐT hoặc email: customer-service lấy lại qua API nội bộ. Payload `userId`, `identifierType` (`PHONE`/`EMAIL`), `changedAt`; không chứa giá trị mới |
| `identity.device.bound.v1`, `identity.device.revoked.v1` | identity-auth | audit, risk, ví | Gắn hoặc gỡ khoá thiết bị. `bound`: `userId`, `deviceId`, `platform`, `keyKind`, `boundAt`. `revoked`: `userId`, `deviceId`, `reason` (`USER`, `LIMIT`, `REPLACED`), `revokedAt`. Không chứa tên thiết bị hay public key. Giai đoạn ví: ví dùng `bound` để hạ hạn mức thiết bị mới |
| `identity.credential.changed.v1` | identity-auth | audit, risk, notification | Đổi mật khẩu, PIN, MFA. Cảnh báo cho chủ tài khoản |
| `identity.stepup.verified.v1`, `identity.stepup.failed.v1` | identity-auth | audit, risk | Dấu vết xác nhận giao dịch, chống dò PIN (giai đoạn ví) |
| `pos.shift.closed.v1` | pos (BC-10) | identity-admin | Thu hồi phiên POS của ca (BR-101). Identity đọc `staffUserId` (uuid) và `closedAt` (ISO-8601) |
| `identity.user.disabled.v1` | identity-admin | pos, opsmonitoring, audit | Chấm dứt ca, ghi nhận. `userId`, `disabledBy` (null khi job tự vô hiệu: không hoạt động 90 ngày, authentik đã khoá), `at` |
| `identity.user.enabled.v1` | identity-admin | customer (thống kê), audit | Tài khoản bị vô hiệu được kích hoạt lại (admin identity hoặc CSKH qua `/internal/v1/customers`): `userId`, `enabledBy`, `at`. Chỉ phát khi trạng thái thật sự đổi từ `DISABLED` sang `ACTIVE` |
| `identity.user.provisioned.v1` | identity-admin | audit | Admin tạo trước tài khoản nhân viên: `userId`, `provisionedBy`, `at`. Không chứa tên hay mã nhân viên |
| `identity.user.erased.v1` | identity-admin | audit | Bằng chứng đã xoá dữ liệu đăng nhập theo yêu cầu NĐ13: `userId`, `erasedAt`. Không chứa PII |
| `identity.auth.login_succeeded.v1`, `identity.auth.login_failed.v1` | identity-auth | audit, risk | Audit và phát hiện bất thường |
| `identity.auth.token_reuse_detected.v1` | identity-token | audit, notification | Cảnh báo bảo mật cho chủ tài khoản |
| `identity.contacts.accessed.v1` | identity-auth | audit | Dấu vết mỗi lần customer-service đọc SĐT/email giải mã: `userId`, `caller`, `accessedAt`. Không chứa PII |
| `identity.customer.accessed.v1` | identity-admin | audit | Dấu vết mỗi lần customer-service tra cứu tài khoản khách (`/internal/v1/customers` lookup, detail): `userId`, `caller`, `kind` (`LOOKUP`/`DETAIL`), `at`. Không chứa PII |
| `identity.session.revoked.v1` | identity-token, identity-admin | audit | |
| `notification.otp.requested.v1` | identity-auth | notification (vệ tinh) | Lệnh gửi OTP cho mọi kênh (`NOTIFICATION_REQUESTED`, `delivery_profile.is_otp=true`, `delivery_profile.channels` theo thứ tự ưu tiên). Notification định tuyến kênh. Mang SĐT/email và mã OTP nên phải mã hoá trường (TODO) và retention ngắn |
| `identity.role.assigned.v1`, `identity.role.revoked.v1` | identity-admin | audit | Dấu vết phân quyền |
| `identity.role.changed.v1`, `identity.permission.changed.v1` | identity-admin | audit | Sửa danh mục qua API. `role.changed`: `roleCode`, `application`, `change` (`CREATED`/`UPDATED`/`ARCHIVED`), `permissionsAdded`, `permissionsRemoved`, `sensitive`, `changedBy`, `at`. `permission.changed`: `permissionCode`, `application`, `change` (`CREATED`/`UPDATED`/`DELETED`), `changedBy`, `at` |
| `identity.role.recertification_due.v1`, `identity.role.recertified.v1` | identity-admin | audit, notification | Rà soát quyền định kỳ (BR-242). `recertification_due`: `userId`, `roleCode`, `lastReviewedAt`, `dueAt` (job hằng tháng, nhắc lại tới khi được rà soát). `recertified`: `userId`, `roleCode`, `recertifiedBy`, `at` |
| `identity.signing_key.created.v1`, `identity.signing_key.activated.v1` | identity-admin | audit | Vòng đời khoá ký. `created`: `tenant`, `kid`, `publishAt`, `signFromAt`, `requestedBy` (null khi job tự tạo). `activated`: `tenant`, `kid`, `previousKid`, `activatedAt`, `previousRetireAt`. Không chứa khoá |
| `identity.policy.changed.v1` | identity-admin | audit | Bản đề xuất được duyệt và có hiệu lực: `tenant`, `version`, `previousVersion` (0 nếu trước đó chưa có), `yamlSha256`, `proposedBy`, `approvedBy`, `changedAt`. Không mang YAML |
| `customer.pii.erased.v1` | customer-service | identity-admin | Ẩn danh hoá định danh, thu hồi phiên. Identity chỉ đọc `userRef` (uuid hoặc null) |

Tích hợp khác:
- **Danh mục consent (customer-service là chủ):** Identity gọi `GET /internal/v1/consent-purposes` của customer-service qua mTLS, nhận mảng `{purposeCode, required, policyVersion}` của các mục đích đang hoạt động. Hợp đồng do Identity đề xuất, customer-service cần cài: xem `docs/customer/consent-purposes-contract.md`. `/register` dựa vào danh mục này để kiểm consent; cache 5 phút, customer-service lỗi thì dùng bản cũ tối đa 1 giờ rồi trả 503 `IDN-5031`.
- **notification-service (BC-17):** Identity sinh và kiểm tra OTP, notification chỉ gửi. Gọi qua SDK `platform-integration`.
- **Đối tác (MoMo, GPBank, Techcombank):** API server-to-server đi qua Partner Gateway, không qua Identity. Identity chỉ tham gia khi người dùng mở webview trong app đối tác và cần phiên hạn chế (`booking:self`).
- **Chatbot (BC-14, kênh `BOT`):** dùng token của chính người dùng, không có quyền riêng.

---

## 10. Phi chức năng, vận hành, bảo mật

### 10.1 Dung lượng (giả định, cần benchmark)

Giả định: online đồng thời 5–10% DAU, access token 15 phút, 10–20% DAU phải đăng nhập tương tác mỗi ngày.

| Hạng mục | 300k DAU | 1M DAU |
|---|---|---|
| Online đồng thời | 15–30k | 50–100k |
| Refresh | 17–33/s | 55–110/s |
| Login tương tác mỗi ngày | 30–60k | 100–200k |
| Login đỉnh ngày mở bán | 20–50/s | 100–400/s |
| CPU cho băm mật khẩu (50–100ms mỗi lần) | 3–5 core | 20–40 core (autoscale) |
| Redis Identity | khoảng 1 GB | khoảng 3 GB |
| PG-IDENTITY | 1 primary + 1 replica | như trái |

Argon2id dùng nhiều bộ nhớ: 500 lần/s x 0,1 giây x 19 MiB khoảng 1 GiB bộ nhớ đồng thời. Chọn tham số `m`, `t`, `p` theo benchmark trên đúng phần cứng (khởi điểm OWASP: m=19 MiB, t=2, p=1).

Giai đoạn ví: xác nhận giao dịch bằng chữ ký khoá thiết bị là ECDSA, rẻ hơn băm mật khẩu nhiều lần. Xác nhận bằng PIN dùng Argon2id nên tính như một lần login và dùng chung bulkhead băm. Tải theo số giao dịch thanh toán, cần ước lượng lại khi có số liệu ví.

### 10.2 Giảm tải ngày mở bán

1. Cho tìm chuyến và xem chỗ trống ở dạng ẩn danh. Chỉ bắt đăng nhập ở bước giữ ghế.
2. Refresh token dài ngày để phần lớn người dùng không phải nhập mật khẩu.
3. Khuyến khích đăng nhập sẵn trước giờ mở bán, ưu tiên passkey và device key (không tốn băm).
4. Pod `identity-auth` có bulkhead và hàng đợi giới hạn cho băm mật khẩu. Hết chỗ thì trả `IDN-4291` kèm `Retry-After`, không để treo.

### 10.3 Khi Redis lỗi

| Thành phần | Hành vi | Lý do |
|---|---|---|
| Route nhạy cảm và toàn bộ backoffice | **Từ chối** (fail-closed) | Không kiểm tra được denylist thì không được phép |
| Xác nhận giao dịch tiền (giai đoạn ví) | **Từ chối** (fail-closed) | Không tạo được challenge một lần thì không được xác nhận giao dịch |
| Route thường | Không bị ảnh hưởng | Không dùng Redis, chỉ verify chữ ký |
| Login, refresh | `IDN-5031` | Cần Redis. Người dùng còn token còn hạn vẫn dùng được route thường tới khi hết 15 phút |
| Rate limit | Giới hạn cục bộ bằng Caffeine ở mức chặt hơn | Tránh mở toang khi Redis lỗi |

### 10.4 Quan sát

Metric (Micrometer): `identity_login_total{method,result}`, `identity_login_duration_seconds`, `identity_hash_queue_depth`, `identity_refresh_reuse_total`, `identity_otp_sent_total{channel,provider}`, `identity_denylist_hit_total`, `identity_redis_unavailable_total`.

Log: tuyệt đối không ghi token, mật khẩu, OTP, email, SĐT (enforce bằng logback filter). Dùng `sid`, `uid`, `X-Correlation-Id` để truy vết trong ELK.

Cảnh báo (mỗi cảnh báo đủ ngưỡng, cửa sổ, người nhận, mức độ, hành động theo BR-247):

| Cảnh báo | Ngưỡng và cửa sổ | Người nhận | Mức | Hành động đề xuất |
|---|---|---|---|---|
| Login thất bại tăng đột biến | > 30% trong 5 phút | Trực ca bảo mật | P2 | Nghi credential stuffing: bật captcha, siết rate limit theo IP |
| Phát hiện dùng lại refresh token | > 20 lần trong 10 phút | Trực ca bảo mật | P2 | Kiểm tra lỗi client single-flight hoặc tấn công |
| Hàng đợi băm mật khẩu đầy | `identity_hash_queue_depth` > 80% trong 3 phút | Trực ca hạ tầng | P2 | Tăng replica `identity-auth` |
| Redis Identity không sẵn sàng | > 1 phút | Trực ca hạ tầng | P1 | Chuyển Sentinel, kiểm tra sự cố |
| Chi phí SMS bất thường | OTP gửi > 3 lần mức nền trong 15 phút | Trực ca bảo mật + Trưởng nhóm | P2 | Nghi SMS pumping: chặn theo đầu số, siết giới hạn |

### 10.5 Danh sách kiểm tra bảo mật

- Argon2id, kiểm tra mật khẩu bị lộ, rehash khi nâng tham số.
- Phản hồi đăng nhập không phân biệt "sai tên" và "sai mật khẩu". So sánh thời gian đều nhau khi tài khoản không tồn tại.
- Khoá lũy tiến, captcha theo tín hiệu, rate limit theo IP, tài khoản, thiết bị, SĐT.
- OTP: lưu băm, tối đa 5 lần thử, hết hạn 5 phút, cooldown gửi lại.
- Refresh: xoay vòng, phát hiện dùng lại, single-flight phía client.
- CORS, CSRF (cookie `SameSite=Strict` cộng header kiểm tra cho web), `state` và PKCE cho mọi OIDC.
- Khoá ký ở Vault, xoay theo bảng §5.4, JWKS không lộ khoá riêng.
- Passkey: kiểm tra `sign_count` tăng (khoá thiết bị không có bộ đếm; chống phát lại bằng challenge dùng một lần). Passkey và device key: thu hồi khi mất máy.
- API `/internal/v1/users/{id}/contacts`: chỉ customer-service gọi được, mTLS theo danh tính service, giới hạn tốc độ, audit mỗi lần gọi, cảnh báo khi tăng đột biến (nguy cơ rút PII hàng loạt).
- Giai đoạn ví: PIN băm Argon2id trên HMAC có pepper ở Vault, khoá sau 5 lần sai; assertion giao dịch dùng một lần (`jti`), gắn `txn_hash`, hết hạn 120 giây; app hiển thị đúng nội dung được ký; gắn thiết bị mới chỉ cho phép sau khi xác thực mạnh và phát sự kiện để ví hạ hạn mức.
- Pentest trước go-live, test tải (k6 hoặc Gatling) với login burst gấp 3–5 lần ước lượng đỉnh.

---

## 11. Kế hoạch phát hành và câu hỏi mở

### 11.1 Phân kỳ

| Giai đoạn | Nội dung |
|---|---|
| Phase 1 (MVP, theo SRS F-002) | Mật khẩu, OTP SMS (email tuỳ chọn), Google, Apple; SSO nhân viên qua authentik; RBAC + ABAC; refresh xoay vòng; denylist; webview đối tác (`booking:self`); sự kiện sang audit |
| Phase 2 | Passkey và device key (FaceID, vân tay), Facebook, VNeID, TOTP, mã khôi phục; step-up MFA đầy đủ cho nhân viên; Zalo ZNS làm kênh OTP thứ hai |
| Phase 3 | Chống gian lận nâng cao (tín hiệu thiết bị, địa lý), internal JWT cho route tiền (D-2) |
| Phase 4 (ví, nếu được duyệt) | Bật `pin`, `stepUp`, `deviceBinding` trong policy; migration `identity-schema-wallet-ready.sql`; xác nhận giao dịch gắn nội dung (mục 7.6) |

**Làm ngay trong MVP vì rẻ và tránh phải sửa sau** (không phải xây ví):
1. Token đã có `acr` và `auth_time` (mục 5.1).
2. Policy đã có khối `pin`, `stepUp`, `deviceBinding` ở trạng thái tắt (mục 6).
3. Khoá gắn thiết bị dùng một bảng `credential_key` cho cả đăng nhập và ký giao dịch.
4. Đặt trước mã lỗi `IDN-4014`, `IDN-4033`, `IDN-4101`, `IDN-4232` và tên sự kiện `identity.device.*`, `identity.credential.*`, `identity.stepup.*`.
5. Identity đã tách khỏi hồ sơ cá nhân, nên về sau KYC và hạn mức ví không buộc phải sửa Identity.

### 11.2 Câu hỏi mở và đề xuất

D-1 (nâng cấp iam-service cũ hay xây mới) đã đóng: xây mới.

| # | Câu hỏi | Đề xuất | Ảnh hưởng |
|---|---|---|---|
| D-2 | Giữ tin cậy header + mTLS hay thêm internal JWT? | MVP giữ header + mTLS. **Bắt buộc internal JWT 60 giây cho route tiền trước khi bật ví**: pod bị chiếm giả `X-User-Id` sẽ chuyển được tiền | Mức chống giả mạo |
| D-3 | Nhà cung cấp SMS, có dùng Zalo ZNS không? | MVP một nhà cung cấp SMS qua notification-service, có lớp trừu tượng nhà cung cấp và chống SMS pumping. ZNS thêm ở Phase 2 (SRS đã nhắc OTP qua SMS hoặc Zalo). Cần báo giá | Chi phí vận hành |
| D-4 | Người đăng quảng cáo (`ADVERTISER`) thuộc realm nào? | Realm thứ ba `ticket-advertiser`: doanh nghiệp, nhiều người dùng, onboarding duyệt tay, không dùng OTP SĐT cá nhân. Chi phí nhỏ: thêm `ADVERTISER` vào CHECK `realm_type` và một dòng `tenant`. Mô hình tổ chức nhiều người dùng làm khi ads-service tới lượt | Mô hình tenant |
| D-5 | Redis Identity tách riêng hay dùng chung? | Tách riêng, cỡ nhỏ (Sentinel, khoảng 3 GB ở 1 triệu DAU) để mở bán ở lõi không làm chậm đăng nhập | Chi phí hạ tầng (OQ-01) |
| D-6 | Vault sẵn sàng trước Sprint 3? (Q-11) | Xác nhận sớm. Nếu chưa, dùng KMS của hạ tầng với envelope encryption làm tạm. Không đặt khoá riêng trong DB trong mọi trường hợp | Chặn xoay khoá và mã hoá PII |
| D-7 | Tên vai trò quầy: `COUNTER_STAFF` hay `COUNTER_AGENT` | Theo SRS (04) vì là tài liệu yêu cầu gốc. Chủ tài liệu xác nhận. `role_code` cấu hình được nên đổi tên không cần migration | Seed vai trò |
| D-8 | MFA bắt buộc cho khách? | Đăng nhập theo rủi ro. Mọi thao tác liên quan nguồn tiền hoặc ví luôn qua xác nhận giao dịch (step-up). Tài khoản chỉ mua vé không bị ép MFA mỗi lần đăng nhập | UX và chi phí SMS |
| D-9 | Mô hình pháp lý của ví: tự xin giấy phép, hợp tác đơn vị đã có phép, hay chỉ điểm hoặc credit nội bộ không rút được? | Hỏi pháp chế trước khi xây bất kỳ số dư nào. Xem `wallet-payment-readiness.md` mục 2 | Quyết định ví đi hướng nào |
| D-10 | PIN có bắt buộc song song với sinh trắc? | PIN là phương án dự phòng khi máy không có sinh trắc. Tier cao yêu cầu khoá gắn thiết bị có xác minh sinh trắc | Trải nghiệm, bảo mật |
| D-11 | Hồ sơ KYC giữ theo luật phòng chống rửa tiền ở đâu? | Module `kyc` riêng trong customer-service, schema tách, thiết kế sẵn để tách thành service | Thời hạn giữ dữ liệu |
| D-12 | OTP sai 3 hay 5 lần? (SRS mâu thuẫn, mục 1 dòng 10) | 3 lần theo BR-100 | Sửa SRS |
