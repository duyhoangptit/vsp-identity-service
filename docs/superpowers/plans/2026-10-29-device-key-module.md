# Module device: khoá gắn thiết bị (FaceID/vân tay) — Implementation Plan

> **For agentic workers:** REQUIRED SUB-SKILL: Use superpowers:subagent-driven-development (recommended) or superpowers:executing-plans to implement this plan task-by-task. Steps use checkbox (`- [ ]`) syntax for tracking.

**Goal:** App mobile đăng ký một khoá EC P-256 nằm trong Secure Enclave/Keystore (mở bằng FaceID/vân tay), rồi đăng nhập bằng chữ ký trên challenge dùng một lần. Kèm theo: danh sách "thiết bị của tôi", gỡ thiết bị, liên kết phiên với `user_device`, và xoá dữ liệu theo NĐ13.

**Architecture:** Module mới `device` sở hữu `user_device` và `credential_key` (CLAUDE.md B.3.2). Nó lo challenge, xác minh chữ ký và vòng đời khoá/thiết bị, đồng thời phát `identity.device.bound.v1` và `identity.device.revoked.v1`. Phần đăng nhập (mở phiên, cấp token) và điều kiện được gắn khoá (xác thực gần đây) nằm ở module `auth`, trong lớp mới `DeviceKeyAuthService`, và chỉ gọi `DeviceApi`. Module `session` được thêm `userDeviceId` để thu hồi được phiên theo thiết bị. Chiều phụ thuộc: `auth → device → session`, `account → device`.

**Tech Stack:** Java 21, JCA (`KeyFactory("EC")`, `Signature("SHA256withECDSA")`), không thêm thư viện. Ngoài ra: Spring Data Redis, `JdbcClient`, JUnit 5, AssertJ, Mockito, Testcontainers PG16.

**Spec:** `CLAUDE.md` B.0 (mục 5), B.3.2 (module `device`), B.4.1 (bảng, ẩn danh hoá), B.4.2 (`idn:chal:{id}` 2 phút), B.5.1 (`amr` `devkey`, `acr`), B.5.5 (yêu cầu với thiết bị gắn khoá), B.7.3 (luồng), B.8.1 (`device-key/register`, `/challenge`, `/login`), B.9 (`identity.device.*`), B.10.5. DDL: `docs/db/identity-schema.sql` (`user_device`, `credential_key`).

## Global Constraints

- Gói `vn.hsr.ticket.identity.device.{api,application,domain,infrastructure}`. `application` không import Spring/JDBC/Redis. Bean chỉ khai ở `IdentityBeans`. `device/api/package-info.java` có `@NamedInterface("api")` giống `session/api`.
- Id sinh bằng `Ulid.next(Clock)`. Thời gian lấy từ `Clock`. Lỗi là `DomainException(IdentityError.X)`. Ghi DB và sự kiện trong `UnitOfWorkPort`, phát qua `OutboxPort`.
- Thuật toán duy nhất: EC P-256, `cose_alg = -7` (ES256). Public key gửi lên là SPKI DER, base64url không padding. Chữ ký là ECDSA DER (dạng iOS `ecdsaSignatureMessageX962SHA256` và Android `SHA256withECDSA` cùng trả về).
- Thông điệp được ký: UTF-8 của `"idn-devkey-v1:" + purpose + ":" + challengeId + ":" + nonce`, với `purpose` là `REGISTER` hoặc `LOGIN`.
- Challenge: 32 byte ngẫu nhiên base64url, khoá Redis `idn:chal:{sha256 hex(challengeId)}`, TTL **2 phút**, dùng một lần (`getAndDelete`), bị tiêu thụ kể cả khi chữ ký sai.
- Đăng nhập bằng khoá thiết bị: `amr = [devkey]`, `acr = "2"`, `authLevel = 2`, phiên khách 30 ngày (`LoginSessions.CUSTOMER_SESSION`), **không** cấp device trust token.
- Gắn khoá chỉ cho token realm khách thoả cả ba điều kiện: `scope` null, `amr` chứa `otp`, `auth_time` không quá **10 phút** (`REAUTH_MAX_AGE`).
- Mỗi `user_device` có tối đa 1 khoá `DEVICE_KEY` ACTIVE. Mỗi người dùng có tối đa **5** thiết bị ACTIVE có khoá.
- `device_hash` = SHA-256 của `deviceId` do app gửi (id cài đặt app, không phải IMEI). `deviceName` tối đa 64 ký tự, không ghi log, không đưa vào sự kiện.
- Payload sự kiện chỉ chứa id, enum và thời điểm: không có SĐT, tên thiết bị, public key.
- Migration: `V<yyyyMMddHHmm>__identity_<mô_tả>.sql`, không sửa migration đã áp dụng.
- Tên test tiếng Việt không dấu, snake_case. Lệnh kiểm nhanh là `mvn test`, lệnh cuối là `mvn verify`.

## Quyết định đã chốt trong plan (cần bạn xác nhận khi review)

1. **Passkey WebAuthn (web) để sang plan riêng.** Passkey dùng `webauthn4j` và định dạng attestation/assertion khác hẳn, còn chung với plan này mỗi bảng `credential_key` (`key_kind = WEBAUTHN`). Plan này chỉ làm `DEVICE_KEY`.
2. **`acr = "2"`, chưa phải `"3"`.** B.5.1 định nghĩa `acr 3` là khoá có xác minh sinh trắc, nhưng server chỉ chứng minh được điều đó khi có attestation (App Attest/Play Integrity). Chưa có attestation thì giữ `"2"` và để `TODO(attestation)` trong `DeviceKeyAuthService`.
3. **Thêm endpoint `POST /api/v1/auth/device-key/register/challenge`** (cần token). Khoá mới phải ký một challenge gắn với `sub` và `sid` để chứng minh đang giữ private key. Không tái dùng `/challenge` của đăng nhập, vì endpoint đó không cần token. Sẽ cập nhật B.8.1.
4. **`credentialId` do server sinh** (16 byte ngẫu nhiên, base64url) và trả về khi gắn khoá, để client không chọn được id trùng.
5. **`/challenge` không lộ `credentialId` có tồn tại hay không:** id lạ vẫn nhận challenge, chỉ tới `/login` mới trả `IDN-4011`.
6. **Gắn lại khoá trên cùng thiết bị** (cùng `device_hash`): thu hồi khoá cũ và giữ nguyên dòng `user_device`. **Vượt 5 thiết bị:** thu hồi thiết bị có `last_seen_at` cũ nhất, phát `device.revoked` với lý do `LIMIT`.
7. **Gỡ thiết bị** (`DELETE /api/v1/me/devices/{id}`): thiết bị và khoá chuyển `REVOKED`, các phiên mở bằng thiết bị đó bị thu hồi với lý do mới `DEVICE_REVOKED` (cần migration CHECK). Không đòi step-up vì đây là thao tác bảo vệ.
8. **Chỉ đăng nhập bằng khoá thiết bị mới ghi `user_device`.** Các cách đăng nhập khác chưa gửi `platform` nên vẫn để `auth_session.user_device_id = NULL`. Ghi thiết bị cho mọi lần đăng nhập (phục vụ trigger `NEW_DEVICE` của `risk`) để plan sau.
9. **Xoá NĐ13:** xoá thật `credential_key` và `user_device`. Trước đó tách phiên khỏi thiết bị (`user_device_id = NULL`) vì FK `RESTRICT`. Dòng `user_account` vẫn giữ.
10. **Chưa làm:** attestation, `sign_count` (khoá thiết bị không có bộ đếm, chỉ WebAuthn có), giới hạn `deviceBinding` của ví, `/internal/v1/users/{id}/devices/{deviceId}/binding` (giai đoạn ví).

## Review Focus

- Chữ ký lấy được ở bước đăng ký đem dùng lại cho đăng nhập (hoặc ngược lại) phải bị từ chối nhờ `purpose` nằm trong thông điệp. Test ở Task 4: `chu_ky_challenge_dang_ky_khong_dung_de_dang_nhap`.
- Challenge đã dùng (kể cả khi chữ ký sai) không dùng lại được. Test ở Task 4: `challenge_dung_mot_lan_ke_ca_khi_chu_ky_sai`.
- Challenge xin cho `credentialId` A mà đem đăng nhập bằng `credentialId` B phải bị từ chối. Test ở Task 4: `challenge_gan_voi_credential_id`.
- Chữ ký DER hỏng hoặc public key không phải P-256 phải trả `false`/`IDN-4222`, không được thành 500. Test ở Task 1: `chu_ky_hong_tra_false` và `khoa_khong_phai_p256_bi_tu_choi`.
- Gỡ thiết bị thì phiên đang mở trên thiết bị đó bị chặn ngay (denylist `sid`), còn phiên trên thiết bị khác vẫn sống. Test ở Task 3: `go_thiet_bi_thu_hoi_phien_cua_thiet_bi_do`.

---

### Task 1: Thông điệp ký và bộ xác minh JCA

**Files:**
- Create: `src/main/java/vn/hsr/ticket/identity/device/domain/DeviceKeyMessage.java`
- Create: `src/main/java/vn/hsr/ticket/identity/device/domain/DeviceKeyVerifierPort.java`
- Create: `src/main/java/vn/hsr/ticket/identity/device/infrastructure/crypto/JcaDeviceKeyVerifier.java`
- Create: `src/test/java/vn/hsr/ticket/identity/support/TestDeviceKeys.java`
- Test: `src/test/java/vn/hsr/ticket/identity/device/infrastructure/crypto/JcaDeviceKeyVerifierTest.java`

**Interfaces:**
- Produces: `enum DeviceKeyMessage.Purpose { REGISTER, LOGIN }`; `static byte[] DeviceKeyMessage.of(Purpose purpose, String challengeId, String nonce)`, theo định dạng ở Global Constraints.
- Produces: `interface DeviceKeyVerifierPort { boolean isSupported(byte[] spkiPublicKey); boolean verify(byte[] spkiPublicKey, byte[] message, byte[] derSignature); }`. Đầu vào hỏng thì trả `false`, không ném lỗi.
- Produces (test): `TestDeviceKeys.generate()` → `TestDeviceKeys.Key` với `byte[] spki()`, `String spkiB64()`, `byte[] sign(byte[] message)`. Sinh khoá bằng JDK `KeyPairGenerator("EC")` với `ECGenParameterSpec("secp256r1")`.

- [ ] **Step 1: Viết test lỗi** `JcaDeviceKeyVerifierTest`:
  - `chu_ky_dung_duoc_chap_nhan`: `verify(k.spki(), msg, k.sign(msg))` là `true`, với `msg = DeviceKeyMessage.of(LOGIN, "c1", "n1")`.
  - `chu_ky_tren_thong_diep_khac_bi_tu_choi`: ký `of(REGISTER, "c1", "n1")` rồi kiểm với `of(LOGIN, "c1", "n1")`, kết quả `false`.
  - `chu_ky_cua_khoa_khac_bi_tu_choi`: `false`.
  - `chu_ky_hong_tra_false`: `verify(k.spki(), msg, new byte[]{1,2,3})` là `false`, không ném lỗi.
  - `khoa_khong_phai_p256_bi_tu_choi`: SPKI của khoá `secp384r1` và của RSA 2048 cho `isSupported` là `false`, còn `isSupported(k.spki())` là `true`. Rác `new byte[]{0}` cho `false`.
  - `thong_diep_dung_dinh_dang`: `new String(DeviceKeyMessage.of(LOGIN, "abc", "xyz"), UTF_8)` bằng `"idn-devkey-v1:LOGIN:abc:xyz"`.
- [ ] **Step 2: Chạy** `mvn test -Dtest=JcaDeviceKeyVerifierTest`. Expected: lỗi biên dịch (chưa có lớp).
- [ ] **Step 3: Cài đặt.** `isSupported`: `KeyFactory.getInstance("EC").generatePublic(new X509EncodedKeySpec(spki))`, rồi kiểm `ECPublicKey.getParams().getCurve()` có bằng curve của `secp256r1` không. Lấy curve tham chiếu bằng `AlgorithmParameters.getInstance("EC")` với `ECGenParameterSpec("secp256r1")`. Bắt `GeneralSecurityException`/`IllegalArgumentException` và trả `false`. `verify` gọi `isSupported` trước, rồi `Signature.getInstance("SHA256withECDSA")`, bắt `SignatureException` và trả `false`.
- [ ] **Step 4: Chạy lại**, Expected: PASS.
- [ ] **Step 5: Commit** `feat(device): thông điệp ký và bộ xác minh khoá thiết bị P-256`.

### Task 2: Phiên gắn với thiết bị

**Files:**
- Create: `src/main/resources/db/migration/identity/V202610291000__identity_session_revoke_reason_device_revoked.sql`
- Modify: `session/api/OpenSessionCommand.java`, `session/api/SessionView.java`, `session/api/SessionApi.java`
- Modify: `session/domain/AuthSession.java`, `session/domain/SessionRepository.java`
- Modify: `session/application/SessionService.java`, `session/infrastructure/persistence/JdbcSessionRepository.java`
- Modify: `src/test/java/vn/hsr/ticket/identity/support/Fakes.java` (`MemorySessionRepository`)
- Test: `src/test/java/vn/hsr/ticket/identity/session/DeviceSessionsTest.java` (mới), `session/infrastructure/SessionAndRoleJdbcIntegrationTest.java`

**Interfaces:**
- Produces: thêm thành phần cuối `UUID userDeviceId` (nullable) vào `OpenSessionCommand`, giữ các constructor cũ (truyền `null`). Thêm thành phần cuối `UUID userDeviceId` vào `SessionView`, giữ các constructor cũ. Thêm `UUID userDeviceId()` vào `AuthSession` qua constructor dài nhất mới, các constructor cũ truyền `null`.
- Produces: `int SessionApi.revokeDevice(UUID userId, UUID userDeviceId, String reason)` thu hồi mọi phiên còn hiệu lực của người dùng mở bằng thiết bị đó, đưa từng `sid` vào denylist, phát `session.revoked`, idempotent, trả số phiên bị thu hồi. Không đặt mốc `uid`.
- Produces: `void SessionApi.detachDevices(UUID userId)`, đặt `user_device_id = NULL` cho mọi phiên của người dùng (dùng trước khi xoá thiết bị theo NĐ13).
- Produces: `SessionRepository.findActiveByDevice(UUID userId, UUID userDeviceId, Instant now)` → `List<AuthSession>`; `SessionRepository.detachDevices(UUID userId)`.

- [ ] **Step 1: Viết migration** theo mẫu `V202610251000`: DROP rồi ADD `ck_auth_session_revoke_reason`, tập giá trị cũ cộng `'DEVICE_REVOKED'`.
- [ ] **Step 2: Viết test lỗi** `DeviceSessionsTest`, dùng `new Wiring().sessions`:
  - `thu_hoi_theo_thiet_bi_chi_cham_phien_cua_thiet_bi_do`: mở 2 phiên với `userDeviceId` D1 và 1 phiên với D2. `revokeDevice(u, D1, "DEVICE_REVOKED")` trả `2`. `findActive` của phiên D2 vẫn có. `denylist` chứa đúng 2 `sid` của D1. `userRevokedSince(u)` rỗng.
  - `thu_hoi_theo_thiet_bi_idempotent`: gọi lần hai trả `0`, không phát thêm `SESSION_REVOKED`.
  - `phien_giu_user_device_id`: `open(...)` với D1 thì `findActive(...).get().userDeviceId()` bằng D1.
- [ ] **Step 3: Chạy** `mvn test -Dtest=DeviceSessionsTest`, Expected: lỗi biên dịch.
- [ ] **Step 4: Cài đặt** domain, service và fake. `revokeDevice` dùng lại đường thu hồi từng phiên mà `revokeChannel` đang dùng.
- [ ] **Step 5: JDBC:** thêm `user_device_id` vào INSERT của `save` (không cập nhật ở `ON CONFLICT`), vào row mapper, `findActiveByDevice`, `detachDevices`. Trong `SessionAndRoleJdbcIntegrationTest`, thêm `phien_luu_va_tach_user_device_id`: chèn tay một dòng `identity.user_device` bằng SQL, lưu phiên có id đó, đọc lại được id. Gọi `detachDevices` xong đọc lại là `null`. Lưu phiên với `revoke_reason = 'DEVICE_REVOKED'` không vi phạm CHECK.
- [ ] **Step 6: Chạy** `mvn test` rồi `mvn verify -Dit.test=SessionAndRoleJdbcIntegrationTest`, Expected: PASS.
- [ ] **Step 7: Commit** `feat(session): gắn phiên với user_device, thu hồi theo thiết bị`.

### Task 3: Module device — gắn khoá, liệt kê, gỡ, xoá

**Files:**
- Create `device/api/`: `package-info.java`, `DeviceApi.java`, `DeviceChallengeView.java`, `BindDeviceKeyCommand.java`, `BoundDevice.java`, `DeviceView.java`, `DevicePlatform.java`, `DeviceBoundPayload.java`, `DeviceRevokedPayload.java`
- Create `device/domain/`: `UserDevice.java`, `DeviceKey.java`, `DeviceRepository.java`, `DeviceChallenge.java`, `DeviceChallengeStorePort.java`
- Create: `device/application/DeviceService.java`
- Modify: `shared/kernel/Topics.java` (`DEVICE_BOUND = "identity.device.bound.v1"`, `DEVICE_REVOKED = "identity.device.revoked.v1"`)
- Modify: `test/.../support/Fakes.java` (`MemoryDeviceRepository implements DeviceRepository, Rollbackable`, `MemoryDeviceChallenges implements DeviceChallengeStorePort`), `support/Wiring.java` (`deviceRepository`, `deviceChallenges`, `deviceService`, đăng ký `deviceRepository` vào `uow`)
- Test: `src/test/java/vn/hsr/ticket/identity/flow/DeviceBindingTest.java`

**Interfaces:**
- Consumes: `DeviceKeyMessage`, `DeviceKeyVerifierPort` (Task 1); `SessionApi.revokeDevice`, `detachDevices` (Task 2).
- Produces `DeviceApi`:
  - `DeviceChallengeView issueRegistrationChallenge(UUID userId, UUID sessionId)`, với `DeviceChallengeView(String challengeId, String nonce, Instant expiresAt)`.
  - `BoundDevice bindKey(BindDeviceKeyCommand c)`, với `BindDeviceKeyCommand(UUID userId, int tenantId, UUID sessionId, String challengeId, String deviceId, DevicePlatform platform, String deviceName, String publicKey, String signature)` (khoá và chữ ký đều base64url) và `BoundDevice(UUID deviceId, String credentialId)`.
  - `List<DeviceView> listActive(UUID userId)`, với `DeviceView(UUID id, DevicePlatform platform, String deviceName, boolean hasDeviceKey, Instant firstSeenAt, Instant lastSeenAt)`, sắp `lastSeenAt` giảm dần.
  - `void revoke(UUID userId, UUID deviceId)`.
  - `void deleteAll(UUID userId)`: gọi trong transaction của bên gọi, idempotent.
- Produces: `enum DevicePlatform { IOS, ANDROID }` (`WEB` dành cho passkey). `DeviceChallengeStorePort { void put(String challengeId, DeviceChallenge c, Duration ttl); Optional<DeviceChallenge> take(String challengeId); }`, với `DeviceChallenge(DeviceKeyMessage.Purpose purpose, UUID userId, UUID sessionId, String credentialId, String nonce)` (ở `REGISTER` thì `credentialId` null, ở `LOGIN` thì `userId`/`sessionId` null).
- Produces: `DeviceBoundPayload(UUID userId, UUID deviceId, String platform, String keyKind, Instant boundAt)`, `DeviceRevokedPayload(UUID userId, UUID deviceId, String reason, Instant revokedAt)`, với `reason` thuộc `USER | LIMIT | REPLACED`. `REPLACED` nghĩa là khoá cũ bị thay trên cùng thiết bị, khi đó `deviceId` là của thiết bị và thiết bị vẫn ACTIVE.
- Hằng: `DeviceService.CHALLENGE_TTL = Duration.ofMinutes(2)`, `MAX_DEVICES = 5`, `REVOKE_REASON = "DEVICE_REVOKED"`.

- [ ] **Step 1: Viết test lỗi** `DeviceBindingTest`. Dùng `Wiring`, đăng ký/đăng nhập OTP để có `userId` và `sid`, khoá lấy từ `TestDeviceKeys`. Helper `bind(key, deviceId)` xin challenge rồi ký `DeviceKeyMessage.of(REGISTER, id, nonce)`.
  - `gan_khoa_thanh_cong_phat_device_bound`: trả `credentialId` (22 ký tự base64url), `listActive` có 1 thiết bị với `hasDeviceKey = true`, outbox có đúng 1 `DEVICE_BOUND`, payload không chứa `deviceName`.
  - `chu_ky_sai_khi_gan_bi_tu_choi`: ký nhầm `nonce`, Expected `IDN-4222`, không có dòng nào được ghi.
  - `khoa_khong_ho_tro_bi_tu_choi`: SPKI của khoá P-384, Expected `IDN-4222`.
  - `challenge_dang_ky_cua_phien_khac_bi_tu_choi`: challenge xin cho `sid` A rồi `bindKey` với `sid` B, Expected `IDN-4101`.
  - `gan_lai_tren_cung_thiet_bi_thay_khoa_cu`: gắn hai lần cùng `deviceId`. Vẫn 1 thiết bị, `credentialId` mới khác cũ, khoá cũ `REVOKED`, có 1 `DEVICE_REVOKED` với lý do `REPLACED`.
  - `qua_5_thiet_bi_thu_hoi_thiet_bi_cu_nhat`: gắn 6 `deviceId`, mỗi lần tiến `clock` 1 phút. Còn 5 thiết bị, thiết bị đầu tiên không còn, lý do `LIMIT`.
  - `go_thiet_bi_thu_hoi_phien_cua_thiet_bi_do`: mở phiên với `userDeviceId` D1 và một phiên không có thiết bị. `revoke(u, D1)`: phiên D1 bị denylist, phiên kia còn, `listActive` rỗng, có `DEVICE_REVOKED` lý do `USER`.
  - `go_thiet_bi_cua_nguoi_khac_tra_404`: Expected `IDN-4041`.
  - `xoa_het_thiet_bi_va_khoa`: `deleteAll(u)` xong thì `listActive` rỗng, `deviceRepository` không còn dòng của `u`, phiên vẫn còn (thu hồi phiên là việc của bên gọi) nhưng `userDeviceId` là `null`. Gọi lần hai không lỗi.
- [ ] **Step 2: Chạy** `mvn test -Dtest=DeviceBindingTest`, Expected: lỗi biên dịch.
- [ ] **Step 3: Cài đặt** domain và `DeviceService`. Các quy tắc:
  - `bindKey`: tiêu thụ challenge trước (một lần). Challenge phải là `REGISTER` và đúng `userId`/`sessionId`, nếu không thì `CHALLENGE_EXPIRED`. Khoá không `isSupported` hoặc chữ ký sai thì `VALIDATION_FAILED`.
  - Base64url hỏng cũng là `VALIDATION_FAILED`.
  - Ghi DB và sự kiện trong một `UnitOfWorkPort`.
  - `device_hash` là SHA-256 của `deviceId`, so khớp bằng `Arrays.equals`.
- [ ] **Step 4: Chạy lại**, Expected: PASS. Chạy thêm `mvn test -Dtest='ArchitectureTest,ModulithTest'`, Expected: PASS (không có vòng phụ thuộc).
- [ ] **Step 5: Commit** `feat(device): gắn khoá thiết bị, liệt kê và gỡ thiết bị`.

### Task 4: Đăng nhập bằng khoá thiết bị và điều kiện gắn khoá (module auth)

**Files:**
- Modify: `device/api/DeviceApi.java`, `device/application/DeviceService.java`
- Create: `device/api/DeviceKeyLogin.java`
- Create `auth/api/`: `DeviceKeyAuthApi.java`, `DeviceKeyLoginCommand.java`, `DeviceKeyBindCommand.java`
- Create: `auth/application/DeviceKeyAuthService.java`
- Modify: `auth/application/LoginSessions.java` (overload nhận `UUID userDeviceId`)
- Modify: `support/Wiring.java` (`deviceKeyAuth`)
- Test: `src/test/java/vn/hsr/ticket/identity/flow/DeviceKeyLoginTest.java`

**Interfaces:**
- Produces `DeviceApi`:
  - `DeviceChallengeView issueLoginChallenge(String credentialId)`: luôn cấp challenge, kể cả khi id lạ.
  - `DeviceKeyLogin verifyLogin(String challengeId, String credentialId, String signature)`, với `DeviceKeyLogin(UUID userId, int tenantId, UUID userDeviceId)`. Khi thành công, cập nhật `credential_key.last_used_at` và `user_device.last_seen_at`. Ném `CHALLENGE_EXPIRED` khi challenge không có, đã dùng hoặc không phải `LOGIN`. Ném `INVALID_CREDENTIALS` khi `credentialId` khác với challenge, khoá hoặc thiết bị không ACTIVE, hoặc chữ ký sai.
- Produces `DeviceKeyAuthApi`:
  - `DeviceChallengeView registrationChallenge(DeviceKeyBindCommand.Caller caller)`.
  - `BoundDevice bind(DeviceKeyBindCommand c)`.
  - `DeviceChallengeView loginChallenge(String credentialId, String ipAddress)`.
  - `AuthResult login(DeviceKeyLoginCommand c)`.
- Produces: `DeviceKeyBindCommand(Caller caller, String challengeId, String deviceId, DevicePlatform platform, String deviceName, String publicKey, String signature)`, với `record Caller(UUID userId, UUID sessionId, String tenantCode, List<String> amr, Instant authTime, String scope)`. Controller dựng `Caller` từ `Jwt`.
- Produces: `DeviceKeyLoginCommand(String challengeId, String credentialId, String signature, String channel, String ipAddress, String requestId)`.
- Hằng: `DeviceKeyAuthService.REAUTH_MAX_AGE = Duration.ofMinutes(10)`, `ACR_DEVICE_KEY = "2"` (`TODO(attestation)`: nâng lên `"3"`).
- Rate limit qua `RateLimiterPort`: `"devkey-ip:" + ip` 30 lần / 5 phút cho cả `loginChallenge` và `login`, vượt thì `RATE_LIMITED` (Retry-After 300).

- [ ] **Step 1: Viết test lỗi** `DeviceKeyLoginTest` (`Wiring`, khoá đã gắn qua `deviceKeyAuth.bind`):
  - `dang_nhap_bang_khoa_thiet_bi_cap_token_devkey`: `amr = [devkey]`, `authLevel = 2`, `deviceTrustToken` null, phiên có `userDeviceId` của thiết bị đã gắn, có 1 `LOGIN_SUCCEEDED` mới với method `devkey`.
  - `chu_ky_challenge_dang_ky_khong_dung_de_dang_nhap`: xin challenge `LOGIN`, ký `DeviceKeyMessage.of(REGISTER, challengeId, nonce)` bằng đúng khoá rồi gửi `/login`, Expected `IDN-4011` (khác `purpose` nên chữ ký không khớp).
  - `challenge_dung_mot_lan_ke_ca_khi_chu_ky_sai`: chữ ký sai trả `IDN-4011`, dùng lại challenge đó với chữ ký đúng trả `IDN-4101`.
  - `challenge_gan_voi_credential_id`: challenge xin cho id A, đăng nhập với id B (khoá B ký đúng), Expected `IDN-4011`.
  - `challenge_het_han_sau_2_phut`: tiến `clock` 121 giây, Expected `IDN-4101`. `MemoryDeviceChallenges` phải đọc `Clock` để mô phỏng TTL.
  - `credential_id_la_van_nhan_challenge`: `loginChallenge("khong-ton-tai", ip)` trả challenge. `login` sau đó trả `IDN-4011`.
  - `thiet_bi_da_go_khong_dang_nhap_duoc`: Expected `IDN-4011`.
  - `tai_khoan_bi_khoa_tra_4231_sau_chu_ky_dung`: đặt tài khoản không active, Expected `IDN-4231`.
  - `gan_khoa_can_xac_thuc_gan_day`: `authTime` cũ 11 phút, Expected `IDN-4034`.
  - `gan_khoa_can_otp_va_phien_day_du`: `amr = [pwd]` cho `IDN-4031`, `scope = "booking:self"` cũng cho `IDN-4031`.
  - `vuot_rate_limit_theo_ip`: lần thứ 31 trả `IDN-4291`.
- [ ] **Step 2: Chạy** `mvn test -Dtest=DeviceKeyLoginTest`, Expected: lỗi biên dịch.
- [ ] **Step 3: Cài đặt.**
  - `bind`/`registrationChallenge`: kiểm `Caller` theo thứ tự scope → amr → auth_time rồi gọi `DeviceApi`. `tenantId` lấy qua `TenantApi.requireByCode`.
  - `login`: rate limit → `devices.verifyLogin` → `accounts.findById` (không active thì `ACCOUNT_LOCKED`) → `unitOfWork.execute(() -> loginSessions.start(..., List.of("devkey"), 2, ACR_DEVICE_KEY, false, null, userDeviceId))`.
  - Kiểm tenant của khoá trùng tenant khách hiện hành, khác thì `INVALID_CREDENTIALS`.
- [ ] **Step 4: Chạy lại**, Expected: PASS. Chạy thêm `mvn test` (đổi `LoginSessions` không làm hỏng luồng khác).
- [ ] **Step 5: Commit** `feat(auth): đăng nhập bằng khoá gắn thiết bị`.

### Task 5: Xoá dữ liệu NĐ13 xoá thiết bị

**Files:**
- Modify: `account/application/AccountErasureService.java` (thêm `DeviceApi`, bỏ `user_device`/`credential_key` khỏi `TODO(device)`, giữ `mfa_factor`/`mfa_recovery_code`)
- Modify: `IdentityBeans.accountErasureApi`, `support/Wiring.java`, `support/Fakes.java` (`MemoryDeviceRepository.failOnDelete()`)
- Test: `src/test/java/vn/hsr/ticket/identity/flow/AccountErasureTest.java`

**Interfaces:**
- Consumes: `DeviceApi.deleteAll` (Task 3). Thứ tự trong transaction: `sessions.revokeAll` rồi mới `devices.deleteAll` (vì `deleteAll` tách phiên trước khi xoá thiết bị).

- [ ] **Step 1: Viết test lỗi** trong `AccountErasureTest`:
  - `xoa_du_lieu_xoa_thiet_bi_va_khoa`: gắn khoá, `erase(u)` xong thì `deviceService.listActive(u)` rỗng và `deviceRepository` không còn dòng.
  - `xoa_du_lieu_loi_thiet_bi_thi_rollback_het`: cho `MemoryDeviceRepository.failOnDelete()` ném lỗi. Tài khoản vẫn ACTIVE, phiên vẫn còn, không có `USER_ERASED`.
- [ ] **Step 2: Chạy** `mvn test -Dtest=AccountErasureTest`, Expected: FAIL.
- [ ] **Step 3: Cài đặt**, Step 4: chạy lại `mvn test -Dtest='AccountErasureTest,ModulithTest'`, Expected: PASS.
- [ ] **Step 5: Commit** `feat(account): xoá thiết bị và khoá khi xoá dữ liệu cá nhân`.

### Task 6: Adapter JDBC và Redis

**Files:**
- Create: `device/infrastructure/persistence/JdbcDeviceRepository.java`
- Create: `device/infrastructure/redis/RedisDeviceChallengeStore.java`
- Test: `src/test/java/vn/hsr/ticket/identity/device/infrastructure/DeviceJdbcIntegrationTest.java`, `device/infrastructure/redis/RedisDeviceChallengeStoreTest.java`

**Interfaces:**
- Consumes: `DeviceRepository`, `DeviceChallengeStorePort` (Task 3). Bảng có sẵn từ `V202610192100`: `user_device`, `credential_key` (`key_kind = 'DEVICE_KEY'`, `cose_alg = -7`).

- [ ] **Step 1: Viết test lỗi** `RedisDeviceChallengeStoreTest`, mock `StringRedisTemplate` theo mẫu `RedisSocialFlowStoreTest`:
  - `challenge_luu_bam_va_dung_mot_lan`: khoá bắt đầu bằng `idn:chal:` và không chứa `challengeId`, TTL truyền vào là 2 phút. `take` lần một trả bản ghi đủ trường, lần hai rỗng.
  - `gia_tri_hong_tra_rong`: giá trị Redis không parse được thì `take` trả `Optional.empty()`, không ném lỗi.
- [ ] **Step 2: Viết test lỗi** `DeviceJdbcIntegrationTest` (Testcontainers PG16, Flyway theo mẫu `SessionAndRoleJdbcIntegrationTest`):
  - `luu_va_doc_thiet_bi_va_khoa`: tìm được theo `(user_id, device_hash)` và theo `credential_id`.
  - `trung_credential_id_vi_pham_uq`: ném `DataIntegrityViolationException`.
  - `xoa_het_theo_user`: xoá `credential_key` trước rồi `user_device`, không vi phạm FK khi phiên đã được tách.
- [ ] **Step 3: Chạy** `mvn test -Dtest=RedisDeviceChallengeStoreTest`, Expected: lỗi biên dịch.
- [ ] **Step 4: Cài đặt.** Redis dùng `opsForValue().set(key, value, ttl)` và `getAndDelete`, giá trị dạng `purpose|userId|sessionId|credentialId|nonce` (rỗng thì để chuỗi rỗng). JDBC dùng `JdbcClient` với tham số đặt tên, `bytea` qua `byte[]`.
- [ ] **Step 5: Chạy** `mvn verify -Dit.test=DeviceJdbcIntegrationTest`, Expected: PASS.
- [ ] **Step 6: Commit** `feat(device): adapter JDBC và Redis cho khoá thiết bị`.

### Task 7: Web, bean và tài liệu

**Files:**
- Create: `auth/infrastructure/web/DeviceKeyController.java` (`/api/v1/auth/device-key`)
- Create: `device/infrastructure/web/MyDevicesController.java` (`/api/v1/me/devices`)
- Modify: `IdentityBeans.java` (`deviceRepository`, `deviceChallengeStore`, `deviceKeyVerifier`, `deviceApi`, `deviceKeyAuthApi`)
- Modify: `shared/infrastructure/security/IdentitySecurityConfig.java`: `permitAll` cho `POST /api/v1/auth/device-key/challenge` và `/login`. `register` và `register/challenge` cần token.
- Modify: `CLAUDE.md` (A.5 thêm dòng "Khoá thiết bị", sửa dòng `auth_session.user_device_id`, B.8.1, B.9 bỏ "giai đoạn ví" khỏi `device.*`), `docs/api-gap-analysis.md` (chuyển device-key sang "đã có", passkey còn lại)
- Test: `src/test/java/vn/hsr/ticket/identity/device/infrastructure/web/DeviceKeyWebTest.java`

**Interfaces (HTTP):**
- `POST /register/challenge` (token) → 200 `{challengeId, nonce, expiresAt}`.
- `POST /register` (token) với `{challengeId, deviceId, platform: IOS|ANDROID, deviceName?, publicKey, signature}` → 201 `{deviceId, credentialId}`.
- `POST /challenge` với `{credentialId}` → 200 `{challengeId, nonce, expiresAt}`.
- `POST /login` với `{challengeId, credentialId, signature, channel}` → 200 `LoginResponse` (giống `/otp/verify`).
- `GET /api/v1/me/devices` → `[{deviceId, platform, deviceName, hasDeviceKey, firstSeenAt, lastSeenAt, current}]`. `current` là thiết bị của phiên trong token, đọc qua `SessionApi.findActive(sid).userDeviceId()`. Header `Cache-Control: no-store`.
- `DELETE /api/v1/me/devices/{id}` → 204.
- Ràng buộc DTO: `deviceId` 8–128 ký tự, `deviceName` tối đa 64, `publicKey` tối đa 512, `signature` tối đa 256. Các DTO override `toString()` để không in khoá/chữ ký (theo mẫu `MeIdentifiersController.ChangeBody`).

- [ ] **Step 1: Viết test lỗi** `DeviceKeyWebTest`: `MockMvcBuilders.standaloneSetup(controller).setControllerAdvice(new ProblemExceptionHandler(...))`, mock `DeviceKeyAuthApi`/`DeviceApi`/`SessionApi`, principal `Jwt` dựng tay (chưa có test web nào trong repo, nên không kéo cả security config vào):
  - `login_tra_token`: `/login` hợp lệ trả 200 kèm `accessToken`.
  - `platform_la_tra_422`: `platform: "WINDOWS"` trả 422 `IDN-4222`.
  - `danh_sach_thiet_bi_no_store`: header `Cache-Control` chứa `no-store`, `current` đúng thiết bị của `sid`.
  - `dto_khong_in_khoa_va_chu_ky`: `toString()` của body `register` không chứa giá trị `publicKey`/`signature`.
  - Phần `permitAll` và 401 khi thiếu token kiểm ở Step 5 (chạy thật).
- [ ] **Step 2: Chạy**, Expected: FAIL. **Step 3: Cài đặt** controller, bean và security.
- [ ] **Step 4: Chạy** `mvn verify` (gồm ArchUnit, Modulith, failsafe), Expected: BUILD SUCCESS.
- [ ] **Step 5: Kiểm tay trên local:** `docker compose up -d`, nạp `.env`, `mvn spring-boot:run -Dspring-boot.run.profiles=local`. Dùng script nhỏ (JDK `jshell` hoặc `openssl ecparam -name prime256v1`) để sinh khoá, ký thông điệp, rồi chạy đủ chuỗi OTP → `register/challenge` → `register` → `challenge` → `login`. Expected: token có `amr=["devkey"]`, `acr="2"`.
- [ ] **Step 6: Cập nhật tài liệu** như ở mục Files rồi commit `feat(device): endpoint khoá thiết bị và thiết bị của tôi; cập nhật tài liệu`.
