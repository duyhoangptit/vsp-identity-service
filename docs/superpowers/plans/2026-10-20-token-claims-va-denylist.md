# Claims access token và denylist theo uid — Implementation Plan

> **For agentic workers:** REQUIRED SUB-SKILL: Use superpowers:subagent-driven-development (recommended) or superpowers:executing-plans to implement this plan task-by-task. Steps use checkbox (`- [ ]`) syntax for tracking.

**Goal:** Đưa access token về đúng hợp đồng CLAUDE.md mục 5.1 và làm `revokeAll` chặn được mọi access token còn hạn của người dùng qua mốc `nbf` theo `uid` (mục 5.3).

**Architecture:** Task 1 đổi tập claim của JWT (bỏ `tenant`/`channel`, thêm `aud`/`chn`, `acr` là chuỗi số) ở lớp `domain` + adapter Nimbus. Task 2 thêm cổng `denyUser` vào `SessionDenylistPort`, adapter Redis ghi `idn:deny:uid:{uid}`, và `SessionService.revokeAll` gọi nó kể cả khi người dùng không còn phiên nào. Hai task độc lập, không dùng chung code.

**Tech Stack:** Java 21, Nimbus JOSE JWT 10.10, Spring Data Redis (`StringRedisTemplate`), JUnit 5, AssertJ, Mockito (đã có trong `spring-boot-starter-test`).

**Spec:** `CLAUDE.md` mục 5.1 (claim), 5.3 (thu hồi), 4.2 (khoá Redis); đối chiếu ở phần "Lệch so với thiết kế" #1 và #2 của bản review 2026-10-20.

## Global Constraints

- Access token ES256, TTL 15 phút (`TokenService.ACCESS_TTL`); `aud` = `ticket-platform`.
- Claim khách hàng theo 5.1: `iss, sub, aud, jti, sid, chn, amr, acr, auth_time` (cộng `iat`, `exp`). Không nhúng `roles`/`perms`/`scope` cho khách. Không PII trong token.
- `acr` là chuỗi `"1"`, `"2"` hoặc `"3"`. OTP là một yếu tố nên `"1"`.
- Khoá Redis: `idn:deny:sid:{sid}`, `idn:deny:uid:{uid}`; TTL denylist = `ACCESS_TTL` (15 phút).
- Thời gian lấy từ `Clock` inject, không gọi `Instant.now()` (A.3). Tên test tiếng Việt không dấu snake_case.
- Lớp `application` không import Spring/Redis; adapter Redis nằm ở `infrastructure` và được khai báo `@Bean` ở `IdentityBeans` (đã có sẵn, không cần đổi wiring).
- Lệnh kiểm: `mvn test` (nhanh), cuối cùng `mvn test -Dtest='ArchitectureTest,ModulithTest'`. Thư mục này **không phải git repo** nên plan không có bước commit.

## Quyết định đã chốt trong plan (cần bạn xác nhận khi review)

1. **Bỏ claim `tenant` và `channel`**, thay bằng `chn`. Tenant đã nằm trong `iss` (`.../t/<tenant>`), 5.1 không có claim `tenant`. Chưa có consumer nào đọc hai claim cũ.
2. **Quy tắc mốc `uid` cho gateway:** giá trị key là epoch giây của lúc thu hồi (`now`), gateway **từ chối token có `iat <= mốc`**. Chọn `<=` để không có khe hở trong cùng một giây; đổi lại, đăng nhập lại trong cùng giây với logout-all sẽ bị từ chối (không thực tế vì phải qua OTP).
3. **Chưa làm denylist `jti`.** Hiện không có use case nào thu hồi riêng một token (chỉ `revokeAll`, `revoke(sid)` và reuse detection). Thêm cổng mà không có người gọi là mã chết; làm khi có endpoint `/internal/v1/sessions/{sid}/revoke` hoặc introspection. Nếu bạn muốn có sẵn `jti` ngay, thêm Task 3.

## Review Focus

- Token cấp trước `revokeAll` của một người dùng **không còn phiên nào** (vô hiệu tài khoản nhân viên đã hết phiên) vẫn phải bị mốc `uid` chặn — Task 2 test `thu_hoi_moi_phien_ke_ca_khi_khong_con_phien_van_dat_moc_uid`.
- `revokeAll` gọi hai lần liên tiếp: lần sau không được làm mốc lùi về trước — Task 2 test `moc_uid_chi_tien_len`.
- Claim cũ `tenant`/`channel` không được rò lại vào token — Task 1 test `token_khong_con_claim_tenant_va_channel`.
- `auth_time` phải là số nguyên giây, không phải mili-giây hay chuỗi — Task 1 test `token_ky_dung_claim_theo_muc_5_1`.
- `acr` sai kiểu (số thay vì chuỗi) làm gateway so sánh lệch — Task 1 test cùng tên khẳng định `getStringClaim("acr")`.

---

### Task 1: Claims access token theo mục 5.1

**Files:**
- Modify: `src/main/java/vn/hsr/ticket/identity/token/domain/AccessClaims.java`
- Modify: `src/main/java/vn/hsr/ticket/identity/token/infrastructure/jwt/NimbusAccessTokenIssuer.java`
- Modify: `src/main/java/vn/hsr/ticket/identity/token/application/TokenService.java` (private `accessToken(...)` và hai chỗ gọi, dòng ~110-115)
- Modify: `src/main/java/vn/hsr/ticket/identity/auth/application/AuthService.java` (`ACR_OTP`, javadoc dòng 36)
- Test: `src/test/java/vn/hsr/ticket/identity/token/infrastructure/jwt/NimbusAccessTokenIssuerTest.java` (mới)

**Interfaces:**
- Produces: `AccessClaims(String issuer, UUID subject, UUID sessionId, String channel, String acr, List<String> amr, Instant authTime, Instant issuedAt, Instant expiresAt, String jwtId)` — bỏ tham số `tenant`; các tham số còn lại giữ thứ tự cũ. Thêm hằng `AccessClaims.AUDIENCE = "ticket-platform"`.
- Produces: JWT với claim `iss, sub, aud(["ticket-platform"]), jti, iat, exp, sid, chn, acr, amr, auth_time` và header `alg=ES256, typ=JWT, kid`.
- Consumes: `LocalSigningKeyProvider(String keyId)` và `NimbusAccessTokenIssuer(SigningKeyProvider)` đã có.

- [ ] **Step 1: Viết test lỗi** `NimbusAccessTokenIssuerTest` (không cần Spring), dựng `new NimbusAccessTokenIssuer(new LocalSigningKeyProvider("test-1"))` và một `AccessClaims` cố định (`issuer = "https://id.test/t/ticket-customer"`, `channel = "APP"`, `acr = "1"`, `amr = List.of("otp")`, `authTime = Instant.ofEpochSecond(1_800_000_000L)`):
  - `token_ky_dung_claim_theo_muc_5_1`: parse bằng `SignedJWT.parse`, verify chữ ký bằng `ECDSAVerifier(new LocalSigningKeyProvider(...).activeKey().toPublicJWK())` (dùng cùng một provider với issuer); assert `getAudience()` bằng `List.of("ticket-platform")`, `getStringClaim("chn")` = `"APP"`, `getStringClaim("acr")` = `"1"`, `getStringListClaim("amr")` = `List.of("otp")`, `getLongClaim("auth_time")` = `1_800_000_000L`, `getStringClaim("sid")`/`getSubject()`/`getJWTID()` khớp đầu vào, header `getAlgorithm()` = `JWSAlgorithm.ES256` và `getKeyID()` = `"test-1"`.
  - `token_khong_con_claim_tenant_va_channel`: `getClaim("tenant")` và `getClaim("channel")` đều `null`.
- [ ] **Step 2: Chạy để thấy lỗi biên dịch/FAIL:** `mvn test -Dtest=NimbusAccessTokenIssuerTest`. Expected: FAIL (compile error vì `AccessClaims` còn tham số `tenant`).
- [ ] **Step 3: Sửa `AccessClaims`**: bỏ `tenant`, thêm `public static final String AUDIENCE = "ticket-platform"`, cập nhật javadoc.
- [ ] **Step 4: Sửa `NimbusAccessTokenIssuer`**: thêm `.audience(AccessClaims.AUDIENCE)`, đổi `.claim("channel", ...)` thành `.claim("chn", ...)`, bỏ `.claim("tenant", ...)`, cập nhật javadoc liệt kê claim.
- [ ] **Step 5: Sửa `TokenService.accessToken(...)`**: bỏ tham số `tenant`, cập nhật hai chỗ gọi (trong `issue` và `refresh`) và lời gọi `new AccessClaims(...)`. `RefreshData.tenantCode` vẫn giữ (dùng cho issuer).
- [ ] **Step 6: Đổi `AuthService.ACR_OTP` từ `"loa1"` sang `"1"`** và sửa javadoc tương ứng (`acr "1" = một yếu tố (OTP)`).
- [ ] **Step 7: Chạy toàn bộ:** `mvn test`. Expected: PASS, gồm cả `OtpLoginFlowTest` (`FakeIssuer` chỉ lưu `AccessClaims` nên không bị ảnh hưởng ngoài việc biên dịch).
- [ ] **Step 8: Cập nhật tài liệu** trong `CLAUDE.md`: mục 5.1 thêm một dòng ghi `acr` là chuỗi `"1"|"2"|"3"` và token không có claim `tenant` (tenant lấy từ `iss`); mục A.5 không cần đổi.

---

### Task 2: Mốc thu hồi theo `uid` (`idn:deny:uid:{uid}`)

**Files:**
- Modify: `src/main/java/vn/hsr/ticket/identity/session/domain/SessionDenylistPort.java`
- Modify: `src/main/java/vn/hsr/ticket/identity/session/infrastructure/redis/RedisSessionDenylist.java`
- Modify: `src/main/java/vn/hsr/ticket/identity/session/application/SessionService.java` (`revokeAll`)
- Modify: `src/test/java/vn/hsr/ticket/identity/support/Fakes.java` (`MemoryDenylist`)
- Test: `src/test/java/vn/hsr/ticket/identity/session/infrastructure/redis/RedisSessionDenylistTest.java` (mới, Mockito)
- Test: `src/test/java/vn/hsr/ticket/identity/session/RevokeAllTest.java` (mới, dùng `Wiring`)

**Interfaces:**
- Produces: `SessionDenylistPort.denyUser(UUID userId, Instant notBefore, Duration ttl)` — ghi key `idn:deny:uid:{userId}` = epoch giây của `notBefore`, TTL `ttl`; **không bao giờ hạ mốc**: nếu key đang có giá trị lớn hơn thì giữ nguyên.
- Produces: `SessionDenylistPort.userDeniedSince(UUID userId): Optional<Instant>` — đọc mốc hiện tại (phục vụ test và introspection sau này).
- Produces: `Fakes.MemoryDenylist.users: Map<UUID, Instant>` (public, để test đọc).
- Consumes: `SessionService` đã có `denylist`, `clock`, `accessTokenTtl`, `unitOfWork`.

- [ ] **Step 1: Viết test adapter** `RedisSessionDenylistTest` với `StringRedisTemplate` mock và `ValueOperations<String,String>` mock:
  - `deny_user_ghi_khoa_idn_deny_uid_voi_epoch_giay_va_ttl`: `denyUser(uid, Instant.ofEpochSecond(1_800_000_000L), Duration.ofMinutes(15))` khi `get("idn:deny:uid:"+uid)` trả `null` → `verify(ops).set("idn:deny:uid:"+uid, "1800000000", Duration.ofMinutes(15))`.
  - `moc_uid_chi_tien_len`: `get(...)` trả `"1800000500"`, gọi `denyUser` với mốc `1_800_000_000` → `verify(ops, never()).set(anyString(), anyString(), any(Duration.class))`.
  - `user_denied_since_doc_lai_moc`: `get(...)` trả `"1800000000"` → `userDeniedSince(uid)` = `Optional.of(Instant.ofEpochSecond(1_800_000_000L))`; trả `null` → `Optional.empty()`.
- [ ] **Step 2: Viết test luồng** `RevokeAllTest` với `Wiring w`:
  - `thu_hoi_moi_phien_dat_moc_uid_va_deny_sid`: đăng nhập OTP như `OtpLoginFlowTest` (helper riêng trong lớp test: gọi `w.auth.requestLoginOtp(new RequestOtpCommand("CUSTOMER","0912345678","1.2.3.4"))` rồi `w.auth.loginWithOtp(new OtpLoginCommand("CUSTOMER","0912345678", w.sender.lastCode,"APP","dev-1","1.2.3.4","req-1", List.of()))`), lấy `userId = result.userId()`, `sid = w.issuer.last.sessionId()`; `w.sessions.revokeAll(userId, "LOGOUT_ALL")`; assert `w.denylist.denied` chứa `sid`, `w.denylist.users.get(userId)` = `w.clock.instant()`, `w.sessions.findActive(sid)` rỗng.
  - `thu_hoi_moi_phien_ke_ca_khi_khong_con_phien_van_dat_moc_uid`: gọi `w.sessions.revokeAll(UUID.randomUUID(), "ACCOUNT_DISABLED")` cho người chưa từng có phiên → `w.denylist.users` có đúng mốc `w.clock.instant()` cho uid đó.
- [ ] **Step 3: Chạy để thấy lỗi:** `mvn test -Dtest='RedisSessionDenylistTest,RevokeAllTest'`. Expected: FAIL (compile error: `denyUser`/`userDeniedSince`/`users` chưa có).
- [ ] **Step 4: Thêm hai phương thức vào `SessionDenylistPort`** với javadoc nêu quy tắc cho gateway: "token bị từ chối nếu `iat <= mốc`; key hết hạn sau `ttl` vì mọi token cũ đã tự hết hạn".
- [ ] **Step 5: Cài đặt trong `RedisSessionDenylist`:** hằng `USER_PREFIX = "idn:deny:uid:"`; `denyUser` đọc giá trị hiện có, chỉ `set` khi chưa có hoặc nhỏ hơn mốc mới (đọc-rồi-ghi là đủ vì hai lần thu hồi sát nhau cùng đặt mốc xấp xỉ nhau; ghi chú điều này bằng một dòng comment); `userDeniedSince` parse epoch giây.
- [ ] **Step 6: Cập nhật `Fakes.MemoryDenylist`:** thêm `public final Map<UUID, Instant> users = new HashMap<>()`, cài `denyUser` (chỉ tiến lên) và `userDeniedSince`.
- [ ] **Step 7: Sửa `SessionService.revokeAll`:** trong `unitOfWork.run`, gọi `denylist.denyUser(userId, clock.instant(), accessTokenTtl)` **trước** vòng `forEach(revokeInternal)` để mốc được đặt kể cả khi `findActiveByUser` trả rỗng.
- [ ] **Step 8: Chạy test mới rồi toàn bộ:** `mvn test -Dtest='RedisSessionDenylistTest,RevokeAllTest'` rồi `mvn test`. Expected: PASS.
- [ ] **Step 9: Cập nhật tài liệu** trong `CLAUDE.md`: mục 5.3 ghi rõ giá trị key `idn:deny:uid:{uid}` là epoch giây và quy tắc gateway `iat <= mốc` thì từ chối; mục A.5 thêm dòng "denylist `uid` đã có; denylist `jti` chưa có (chưa có use case)".

---

### Task 3 (chỉ làm nếu bạn muốn): Denylist `jti`

Thêm `SessionDenylistPort.denyToken(String jti, Duration ttl)` ghi `idn:deny:jti:{jti}`, TTL 15 phút, kèm test Mockito tương tự Task 2 bước 1. Không có người gọi cho tới khi có endpoint thu hồi nội bộ, nên mặc định **bỏ qua**.

## Kiểm tra cuối

- [ ] `mvn test` toàn bộ pass.
- [ ] `mvn test -Dtest='ArchitectureTest,ModulithTest'` pass (không phụ thuộc chéo module mới).
- [ ] `grep -rn '"tenant"\|"channel"\|loa1' src/main` không còn kết quả liên quan đến claim token.

## Self-review

- **Spec coverage:** 5.1 claim (`aud`, `chn`, `acr`) → Task 1; 5.3 mốc `nbf` theo `uid` → Task 2; `jti` có chủ đích loại ra (quyết định 3).
- **Type consistency:** `AccessClaims` bỏ `tenant` ở cả Task 1 (record, issuer, `TokenService`) và `Fakes.FakeIssuer` không cần sửa vì chỉ lưu bản ghi; `denyUser`/`userDeniedSince`/`users` dùng nhất quán giữa port, adapter, fake và test.
- **Rủi ro còn lại:** gateway chưa tồn tại trong repo này, nên hợp đồng (`chn`, `acr` chuỗi, quy tắc `iat <= mốc`) cần được thông báo cho đội gateway; plan chỉ ghi vào CLAUDE.md.
