# Staff Password Login Implementation Plan

> **For agentic workers:** REQUIRED SUB-SKILL: Use superpowers:subagent-driven-development (recommended) or superpowers:executing-plans to implement this plan task-by-task. Steps use checkbox (`- [ ]`) syntax for tracking.

**Goal:** Nhân viên đăng nhập console bằng mã NV + mật khẩu (song song SSO), bật/tắt theo policy realm, chạy được e2e ở local không cần authentik.

**Architecture:**
- Identity thêm use case `StaffPasswordAuthService` trong module `staffbroker`. Use case này tái dùng `CredentialApi`, `SessionApi`, `TokenApi` qua `api` của từng module, theo đúng mẫu của `StaffBrokerService`.
- Policy thêm `password.enabled` (mặc định `false`). Local bật bằng script SQL, và có runner seed một admin.
- Frontend: `AuthClient` thêm mode `login`. `@vsp/shell` có `LoginPage`. `StepUpNotice` của console mở modal nhập mật khẩu khi phiên đăng nhập bằng mật khẩu.

**Tech Stack:**
- Identity: Java 21, Spring Boot 4.1, JUnit 5 + AssertJ + Mockito, `support/Wiring` + `Fakes`, MockMvc (`SecurityChainTest`).
- Frontend: React 19, Mantine 8, Vitest, MSW, pnpm + turbo.

**Spec:** `vsp-identity-service/docs/superpowers/specs/2026-12-01-staff-password-login-design.md`

## Global Constraints

- **Package và ghép bean:** `com.vsp.identity.<module>.<layer>`. Lớp `application` không import Spring. Bean chỉ ghép trong `IdentityBeans`.
- **Thời gian:** lấy từ `Clock`, không gọi `Instant.now()`.
- **Lỗi:** `DomainException(IdentityError.X)`, không thêm mã lỗi mới. Dùng: `INVALID_CREDENTIALS` (IDN-4011), `ACCOUNT_LOCKED` (IDN-4231), `RATE_LIMITED` (IDN-4291), `FORBIDDEN` (IDN-4031), `STEP_UP_FAILED` (IDN-4014), `SESSION_REVOKED` (IDN-4013), `VALIDATION_FAILED` (IDN-4222).
- **Không log hay đưa vào `toString()`:** mật khẩu, mã NV, token. Payload sự kiện không chứa PII.
- **Tên test:** tiếng Việt không dấu, snake_case.
- **Thứ tự kiểm khi đăng nhập:** kiểm policy password, rồi rate limit, rồi định danh, rồi mật khẩu, cuối cùng là `active`. Trạng thái tài khoản chỉ lộ ra sau khi mật khẩu đúng.
- **Rate limit:**
  - IP: `staff-login-ip:<ip>`, 30 lần / 5 phút, vượt thì `RATE_LIMITED` kèm retry 300 giây.
  - Mã NV: `staff-login-id:<mã chuẩn hoá>`, 10 lần / 15 phút, vượt thì retry 900 giây.
- **Phiên mở bằng mật khẩu:**

  | | `counts-as-mfa=false` (mặc định) | `counts-as-mfa=true` (chỉ local) |
  |---|---|---|
  | `amr` | `["pwd"]` | `["pwd","mfa"]` |
  | level | 1 | 2 |
  | acr | `"1"` | `"2"` |
  | `rbac.activatePendingMfa` | không gọi | gọi |

  TTL phiên lấy `policy.session().absoluteTtl()`, null thì 8 giờ. Sự kiện `LOGIN_SUCCEEDED` mang method `"pwd"`.
- **Kênh:** `channel` thuộc `{"BO","POS"}`, null thì `"BO"`, giá trị khác thì `VALIDATION_FAILED`.
- **Cấu hình:** `identity.staff-password.counts-as-mfa` mặc định `false`, chỉ `application-local.yml` đặt `true`.
- **Policy:** không có migration bật `password.enabled`.
- **Frontend:**
  - Access token chỉ nằm trong bộ nhớ, refresh token ở `sessionStorage` (giữ như `AuthClient` hiện tại).
  - `@vsp/auth` không phụ thuộc Mantine hay `@vsp/ui`.
  - Chữ hiển thị tiếng Việt.
- **Kiểm tra cuối:** identity `mvn verify`, frontend `pnpm verify`.

## Review Focus

1. **Tài khoản nhân viên `PENDING`** (tạo trước, chưa từng SSO), mật khẩu đúng: trả `ACCOUNT_LOCKED`, không mở phiên.
   Test: `tai_khoan_pending_mat_khau_dung_bi_tu_choi` (Task 2).
2. **Mã NV nhập chữ thường hoặc có khoảng trắng** (`" nv001 "`): vẫn khớp `NV001` qua `StaffNames.employeeCode`.
   Test: `ma_nhan_vien_chu_thuong_van_dang_nhap_duoc` (Task 2).
3. **Token realm khách gọi step-up password:** `FORBIDDEN`, không đẩy `auth_time`.
   Test: `step_up_phien_khong_phai_nhan_vien_bi_cam` (Task 3).
4. **Refresh token hết hạn khi đang ở trang console (mode `login`):** `RequireAuth` đưa về `/login?returnTo=…` chứ không redirect sang SSO, đăng nhập xong quay lại đúng trang.
   Test: `login mode redirects to /login and comes back` (Task 7).
5. **Bấm "Đăng nhập" hai lần liên tiếp:** chỉ gửi một request.
   Test: `submits once on double click` (Task 8).

---

### Task 1: Policy `password.enabled`

**Files:**
- Modify: `src/main/java/com/vsp/identity/identity/policy/api/TenantPolicy.java`
- Modify: `src/main/java/com/vsp/identity/identity/policy/infrastructure/yaml/YamlPolicyParser.java`
- Modify: mọi chỗ gọi `new TenantPolicy(` (tìm bằng `codegraph explore "TenantPolicy constructor"`, gồm `Fakes`/test)
- Test: `src/test/java/com/vsp/identity/policy/YamlPolicyParserTest.java`

**Interfaces:**
- Produces:
  - `TenantPolicy.Password(boolean enabled)`.
  - `TenantPolicy` thêm thành phần `Password password` ngay sau `Sso sso`, có `Objects.requireNonNull`.
  - `TenantPolicy.defaults(any)` cho `new Password(false)`.

- [ ] **Step 1: Viết test hỏng** trong `YamlPolicyParserTest`:
  - `doc_password_enabled_true`: YAML `"password:\n  enabled: true\n"` → `policy.password().enabled()` là `true`.
  - `thieu_khoi_password_thi_tat`: YAML `"sso:\n  jitProvision: true\n"` → `enabled()` là `false`.
  - `khoi_password_cua_realm_khach_bo_qua_khoa_khac`: YAML `"password:\n  minLength: 10\n  algorithm: ARGON2ID\n"` → parse không lỗi, `enabled()` là `false`.
  - `password_enabled_sai_kieu_bao_loi`: YAML `"password:\n  enabled: \"co\"\n"` → ném `PolicyFormatException`, thông điệp chứa `password.enabled`.
- [ ] **Step 2:** `mvn test -Dtest=YamlPolicyParserTest` → FAIL (không biên dịch được `password()`).
- [ ] **Step 3: Cài đặt.**
  - Thêm record và thành phần như Interfaces.
  - Parser: `Map<String,Object> password = section(root, "password")`, rồi `bool(password, "enabled", "password.enabled", base.password().enabled())`.
  - Sửa mọi chỗ gọi constructor.
  - Cập nhật javadoc của `TenantPolicy`: `password.enabled` đã được đọc, các khoá khác trong khối vẫn bỏ qua.
- [ ] **Step 4:** `mvn test -Dtest='YamlPolicyParserTest,PolicyQueryServiceTest,PolicyAdminServiceTest'` → PASS.
- [ ] **Step 5: Commit** `feat(policy): đọc password.enabled của policy realm`.

### Task 2: `StaffPasswordAuthService.login`

**Files:**
- Create: `src/main/java/com/vsp/identity/identity/staffbroker/api/StaffPasswordAuthApi.java`
- Create: `src/main/java/com/vsp/identity/identity/staffbroker/api/StaffPasswordLoginCommand.java`
- Create: `src/main/java/com/vsp/identity/identity/staffbroker/application/StaffPasswordAuthService.java`
- Test: `src/test/java/com/vsp/identity/staffbroker/StaffPasswordAuthServiceTest.java`

**Interfaces:**
- Consumes:
  - `TenantPolicy.password().enabled()` (Task 1).
  - `StaffProfileRepository.findUserIdByEmployeeCode(String)`, `StaffNames.employeeCode(String)`.
  - `CredentialApi.verify/burn/hasPassword`.
  - `AccountApi.findById/recordLogin`, `RbacApi.activatePendingMfa`.
  - `SessionApi.open(OpenSessionCommand)`, `TokenApi.issue(SessionView, String acr)`.
  - `TenantApi.requireByCode`, `PolicyApi.forTenantCode`, `RateLimiterPort.tryAcquire`.
  - `OutboxPort`, `UnitOfWorkPort`, `LoginSucceededPayload`, `LoginFailedPayload`, `Topics.LOGIN_SUCCEEDED/LOGIN_FAILED`.
- Produces:
  ```java
  public interface StaffPasswordAuthApi {
      TokenPair login(StaffPasswordLoginCommand command);
      TokenPair stepUp(UUID sessionId, UUID userId, String password); // Task 3
  }
  public record StaffPasswordLoginCommand(String employeeCode, String password, String channel,
                                          String ipAddress, String requestId) { /* toString chỉ in channel */ }
  public StaffPasswordAuthService(String staffTenant, boolean countsAsMfa, StaffProfileRepository profiles,
          CredentialApi credentials, AccountApi accounts, RbacApi rbac, SessionApi sessions, TokenApi tokens,
          TenantApi tenants, PolicyApi policies, RateLimiterPort rateLimiter, OutboxPort outbox,
          UnitOfWorkPort unitOfWork, Clock clock)
  ```
  `stepUp` để `throw new UnsupportedOperationException()` cho tới Task 3.

**Chuẩn bị test:**
- Dùng `Wiring w` với tenant `"CUSTOMER"` như `StaffBrokerServiceTest`. Service không phụ thuộc loại realm.
- `Fakes.MemoryStaffProfiles`, `Fakes.CountingRateLimiter`, `RbacApi` mock.
- Bật password bằng một policy ACTIVE có YAML `"password:\n  enabled: true\n"`, nạp vào `w.policyRepository` theo cách `PolicyQueryServiceTest` làm.
- Nhân viên mẫu:
  - `userId = w.accounts.createProvisionedAccount(TENANT).id()`, rồi `w.accounts.activateProvisioned(userId)`.
  - Hồ sơ `profiles.upsert(new StaffProfile(userId, "NV001", …))`.
  - Mật khẩu `w.credentials.store(userId, w.credentials.hash("Mat-khau-dai-10"))`.

- [ ] **Step 1: Viết test hỏng:**
  - `dang_nhap_dung_tra_token_va_mo_phien_pwd`: lệnh `("NV001","Mat-khau-dai-10","BO","1.2.3.4","r1")`.
    - Trả `TokenPair` không null.
    - Phiên có `amr == ["pwd"]`, level 1.
    - Outbox có đúng một `LOGIN_SUCCEEDED`, payload `method == "pwd"`.
    - `rbac.activatePendingMfa` không bị gọi (`verify(rbac, never())`).
  - `counts_as_mfa_thi_amr_co_mfa_va_kich_hoat_vai_tro_cho`: service dựng với `countsAsMfa=true` → `amr == ["pwd","mfa"]`, level 2, `verify(rbac).activatePendingMfa(userId)`.
  - `sai_ma_sai_mat_khau_chua_co_mat_khau_deu_4011`: ba lệnh lần lượt là mã `"NV999"`, mật khẩu sai, nhân viên `NV002` chưa có mật khẩu. Mỗi lệnh ném `DomainException` có `error() == INVALID_CREDENTIALS`, và outbox có `LOGIN_FAILED` tương ứng (payload không chứa mã NV).
  - `password_tat_trong_policy_thi_4031`: policy không có khối password → `FORBIDDEN`.
  - `tai_khoan_pending_mat_khau_dung_bi_tu_choi`: không gọi `activateProvisioned` → `ACCOUNT_LOCKED`, không có phiên nào được mở.
  - `ma_nhan_vien_chu_thuong_van_dang_nhap_duoc`: mã `" nv001 "` → thành công.
  - `kenh_la_bi_tu_choi`: channel `"WEB"` → `VALIDATION_FAILED`.
  - `vuot_gioi_han_theo_ma_thi_4291`: `CountingRateLimiter` cho hết lượt → `RATE_LIMITED`.
- [ ] **Step 2:** `mvn test -Dtest=StaffPasswordAuthServiceTest` → FAIL.
- [ ] **Step 3: Cài đặt `login`** theo thứ tự ở Global Constraints. Khoá thì để `credentials.verify` tự ném. Mở phiên trong `unitOfWork.execute` giống `StaffBrokerService.completeLogin`. `LOGIN_FAILED` ghi qua `unitOfWork.run` như `AuthService.loginFailed`, reason là `UNKNOWN_IDENTIFIER` hoặc `BAD_CREDENTIALS`.
- [ ] **Step 4:** `mvn test -Dtest=StaffPasswordAuthServiceTest` → PASS.
- [ ] **Step 5: Commit** `feat(staffbroker): đăng nhập nhân viên bằng mã NV và mật khẩu`.

### Task 3: `StaffPasswordAuthService.stepUp`

**Files:**
- Modify: `src/main/java/com/vsp/identity/identity/staffbroker/application/StaffPasswordAuthService.java`
- Test: `src/test/java/com/vsp/identity/staffbroker/StaffPasswordAuthServiceTest.java`

**Interfaces:**
- Consumes: `SessionApi.findActive(UUID)`, `SessionApi.reauthenticate(UUID)`, `TenantApi.requireByCode`, `CredentialApi.verify`.
- Produces: `TokenPair stepUp(UUID sessionId, UUID userId, String password)`. Phát token từ phiên đã đẩy `auth_time` lên bằng `tokens.issue(session, acr)`, acr theo `countsAsMfa`.

- [ ] **Step 1: Viết test hỏng:**
  - `step_up_dung_mat_khau_day_auth_time`: đăng nhập, rồi `w.clock` tiến 20 phút, rồi `stepUp(sid, userId, "Mat-khau-dai-10")`.
    - `authenticatedAt` của phiên bằng thời điểm mới.
    - Outbox có thêm `LOGIN_SUCCEEDED` với method `"pwd"`.
    - Trả `TokenPair`.
  - `step_up_sai_mat_khau_4014`: ném `STEP_UP_FAILED`, `authenticatedAt` không đổi.
  - `step_up_phien_khong_phai_nhan_vien_bi_cam`: phiên của tenant khác (tạo qua `w.sessions.open` với tenant id khác) → `FORBIDDEN`.
  - `step_up_phien_cua_nguoi_khac_bi_cam`: `userId` khác chủ phiên → `FORBIDDEN`.
  - `step_up_khi_password_tat_thi_4031`.
- [ ] **Step 2:** `mvn test -Dtest=StaffPasswordAuthServiceTest` → FAIL.
- [ ] **Step 3: Cài đặt.**
  - Kiểm phiên giống `StaffBrokerService.beginStepUp`, đúng `userId` và tenant.
  - `verify` false thì `STEP_UP_FAILED`.
  - `reauthenticate` false thì `SESSION_REVOKED`.
  - Ghi sự kiện, đọc lại phiên, rồi `issue`.
- [ ] **Step 4:** chạy lại → PASS.
- [ ] **Step 5: Commit** `feat(staffbroker): xác thực lại bằng mật khẩu`.

### Task 4: Web, security, bean, cấu hình, tài liệu hợp đồng

**Files:**
- Create: `src/main/java/com/vsp/identity/identity/staffbroker/infrastructure/web/StaffPasswordController.java`
- Modify: `src/main/java/com/vsp/identity/identity/shared/infrastructure/security/IdentitySecurityConfig.java:101`
- Modify: `src/main/java/com/vsp/identity/identity/IdentityBeans.java` (cạnh bean `StaffBrokerService`, khoảng dòng 701)
- Modify: `src/main/resources/application.yml`, `src/main/resources/application-local.yml`
- Modify: `CLAUDE.md` (A.5 các dòng "Policy engine", "Step-up `USER_ADMIN`", thêm dòng "Mật khẩu nhân viên"; B.6; B.8.2)
- Test: `src/test/java/com/vsp/identity/security/SecurityChainTest.java`

**Interfaces:**
- Consumes: `StaffPasswordAuthApi` (Task 2, 3).
- Produces HTTP:

  | Endpoint | Auth | Body | Trả về |
  |---|---|---|---|
  | `POST /backoffice/v1/auth/login` | permitAll | `LoginBody(@NotBlank @Size(max=32) employeeCode, @NotBlank @Size(max=128) password, String channel)` | 200 `TokenPair` |
  | `POST /backoffice/v1/auth/step-up/password` | Bearer | `StepUpPasswordBody(@NotBlank @Size(max=128) password)` | 200 `TokenPair` |

  - Cả hai body có `toString()` che dữ liệu.
  - IP lấy bằng `ClientIpResolver` với `identity.web.trusted-proxy-count`. `X-Request-Id` đi vào `requestId`.
  - Step-up lấy `sid` và `sub` từ `Jwt`.

- [ ] **Step 1: Viết test hỏng** trong `SecurityChainTest`, theo mẫu `sso_login_chuyen_huong_sang_idp` (thêm `@MockitoBean StaffPasswordAuthApi staffPassword`):
  - `dang_nhap_mat_khau_nhan_vien_khong_can_token`: `when(staffPassword.login(any())).thenReturn(TokenPair.bearer("a","r",900))`, POST `{"employeeCode":"NV001","password":"Mat-khau-dai-10"}` → 200, `$.accessToken == "a"`.
  - `step_up_mat_khau_can_token`: POST không có token → 401 với code `IDN-4010`.
  - `step_up_mat_khau_dung_token_nhan_vien`: có token của nhân viên → 200, đúng `sid`/`sub` được chuyển cho `stepUp`.
  - `dang_nhap_mat_khau_thieu_truong_tra_4222`: body `{}` → 422 với code `IDN-4222`.
- [ ] **Step 2:** `mvn test -Dtest=SecurityChainTest` → FAIL.
- [ ] **Step 3: Cài đặt.**
  - Controller theo mẫu `StaffSsoController` và `StaffStepUpController`.
  - Security thêm `.requestMatchers(HttpMethod.POST, "/backoffice/v1/auth/login").permitAll()`. Step-up rơi vào `authenticated()`.
  - Bean `StaffPasswordAuthApi` đọc `@Value("${identity.staff-password.counts-as-mfa:false}")`. Khi `true` thì log WARN một lần, câu: `"identity.staff-password.counts-as-mfa=true: đăng nhập mật khẩu nhân viên được coi như MFA, chỉ dùng ở máy dev"`.
  - `application.yml` thêm `identity.staff-password.counts-as-mfa: false` kèm comment. `application-local.yml` đặt `true`.
  - Cập nhật CLAUDE.md theo spec mục 5.7.
- [ ] **Step 4:** `mvn verify` → PASS (gồm ArchUnit, Modulith). Nếu ArchUnit chặn `staffbroker` dùng `credential.api` thì thêm phụ thuộc được phép trong `package-info`/rule tương ứng.
- [ ] **Step 5: Commit** `feat(staffbroker): API đăng nhập và step-up mật khẩu nhân viên`.

### Task 5: Công cụ local: bật policy, seed admin

**Files:**
- Create: `deploy/local/enable-staff-password.sh`
- Create: `src/main/java/com/vsp/identity/identity/LocalStaffAdminSeeder.java` (gói gốc `com.vsp.identity`, cạnh `IdentityBeans`)
- Modify: `CLAUDE.md` A.5 dòng "Mật khẩu nhân viên" (thêm cách chạy local)
- Test: `src/test/java/com/vsp/identity/flow/LocalStaffAdminSeederTest.java`

**Interfaces:**
- Consumes:
  - `StaffProfileRepository.findUserIdByEmployeeCode` để kiểm mã đã tồn tại chưa. Runner nằm ở gói gốc như `IdentityBeans`, nên được dùng bean này.
  - `StaffDirectoryApi.provision(new ProvisionStaffCommand(code, name, null, null))`, với `provisionedBy` là null (hệ thống tự tạo).
  - `AccountApi.findById/activateProvisioned`.
  - `CredentialApi.hash/store`.
- Produces:
  - `LocalStaffAdminSeeder implements ApplicationRunner`, gắn `@Profile("local")` và `@ConditionalOnProperty("identity.seed.staff-admin.code")`.
  - Đọc thuộc tính `identity.seed.staff-admin.{code,name,password}`, tức biến môi trường `IDENTITY_SEED_STAFF_ADMIN_CODE`, `IDENTITY_SEED_STAFF_ADMIN_NAME`, `IDENTITY_SEED_STAFF_ADMIN_PASSWORD`.
  - Logic thuần đặt trong method `void seed(String code, String name, String password)` để test không cần Spring.
- `enable-staff-password.sh [employeeCode]`:
  - Phần policy làm theo spec mục 5.1 (idempotent, dựa trên bản ACTIVE, một transaction).
  - Có `employeeCode` thì thêm `user_role` `SYSTEM_ADMIN` ACTIVE cho `staff_profile.employee_code = upper(trim(code))`. Nếu đã có thì bỏ qua, nếu không có nhân viên đó thì lỗi rõ ràng.
  - Dùng `docker compose exec -T postgres psql -U identity -d identity -v ON_ERROR_STOP=1` như `seed-sso.sh`.

- [ ] **Step 1: Viết test hỏng** (`Wiring`, gọi `seed` trực tiếp):
  - `seed_tao_nhan_vien_kich_hoat_va_dat_mat_khau`: `seed("ADMIN01","Quản trị local","Mat-khau-dai-10")` → tài khoản ACTIVE và `credentials.verify(userId,"Mat-khau-dai-10")` đúng.
  - `seed_chay_lai_khong_tao_trung`: gọi `seed` hai lần → vẫn một nhân viên, không ném lỗi, mật khẩu là giá trị của lần gọi sau.
- [ ] **Step 2:** `mvn test -Dtest=LocalStaffAdminSeederTest` → FAIL.
- [ ] **Step 3: Cài đặt** runner và script. Runner không log mật khẩu, chỉ log `"Đã seed nhân viên admin local"`. Script không in mật khẩu (script không cần mật khẩu).
- [ ] **Step 4:** `mvn test -Dtest=LocalStaffAdminSeederTest` → PASS. Rồi thử tay:
  1. `docker compose up -d`.
  2. `set -a; source .env; set +a`.
  3. `IDENTITY_SEED_STAFF_ADMIN_CODE=ADMIN01 IDENTITY_SEED_STAFF_ADMIN_NAME="Quản trị local" IDENTITY_SEED_STAFF_ADMIN_PASSWORD=... mvn spring-boot:run -Dspring-boot.run.profiles=local`.
  4. Ở terminal khác: `deploy/local/enable-staff-password.sh ADMIN01`, chạy hai lần. Lần hai phải in "đã bật" và không đổi gì.
  5. `curl -s -XPOST localhost:8080/backoffice/v1/auth/login -H 'Content-Type: application/json' -d '{"employeeCode":"admin01","password":"..."}'` → có `accessToken`.

  Giải mã token ra thì `perms` phải chứa `identity.user.manage` và `amr` là `["pwd","mfa"]`.
- [ ] **Step 5: Commit** `chore(local): bật đăng nhập mật khẩu nhân viên và seed admin ở máy dev`.

### Task 6: Frontend config `auth.mode: 'login'`

Repo `vsp-frontend`.

**Files:**
- Modify: `packages/config/src/runtime-config.ts`
- Test: `packages/config/src/runtime-config.test.ts` (tạo nếu chưa có)

**Interfaces:**
- Produces:
  - `auth.mode: 'sso' | 'dev' | 'login'`.
  - `auth.methods?: ('password' | 'sso')[]`.
  - `export function authMethods(config: RuntimeConfig): ('password' | 'sso')[]`:
    - mode `login`: `methods ?? ['password']`.
    - mode `sso`: `['sso']`.
    - mode `dev`: `[]`.

- [ ] **Step 1: Viết test hỏng:**
  - `accepts login mode`.
  - `rejects unknown mode`: thông điệp chứa `auth.mode must be 'sso', 'dev' or 'login'`.
  - `rejects unknown method`: `methods: ['otp']`, thông điệp chứa `auth.methods`.
  - `authMethods defaults to password in login mode`.
- [ ] **Step 2:** `pnpm --filter @vsp/config test` → FAIL.
- [ ] **Step 3:** Cài đặt, cập nhật comment của `mode`.
- [ ] **Step 4:** chạy lại → PASS.
- [ ] **Step 5: Commit** `feat(config): auth mode login`.

### Task 7: `AuthClient` cho mode `login`

**Files:**
- Modify: `packages/auth/src/auth-client.ts`, `packages/auth/src/AuthProvider.tsx`
- Test: `packages/auth/src/auth.test.ts`

**Interfaces:**
- Consumes: `authMethods` (Task 6).
- Produces:
  - `export class AuthHttpError extends Error { constructor(readonly status: number, readonly code?: string, readonly retryAfterSec?: number) }`. `code` đọc từ body problem+json, `retryAfterSec` đọc từ header `Retry-After`.
  - `AuthClient.loginWithPassword(employeeCode: string, password: string): Promise<string>`: gọi `POST {identity}/backoffice/v1/auth/login` với `{employeeCode, password, channel: ssoChannel ?? 'BO'}`, rồi `setSession`, rồi trả về `returnTo` đã lưu (mặc định `/`) và xoá nó. Lỗi thì ném `AuthHttpError`.
  - `AuthClient.stepUpWithPassword(password: string): Promise<void>`: gọi `POST /backoffice/v1/auth/step-up/password` có Bearer, rồi `setSession`. Lỗi thì ném `AuthHttpError`.
  - `AuthClient.authMethod(): 'password' | 'sso' | undefined`: lấy từ `amr` của access token (có `pwd` thì là `password`). Mode `dev` trả `undefined`.
  - Session lưu thêm `amr: string[]` (decode từ token).
  - `login(returnTo)`: mode `login` thì lưu `vsp.returnTo` rồi `location.assign('/login')`; mode `sso` giữ nguyên hành vi cũ.
  - `logout()`: gọi API logout cho cả `sso` và `login`.

- [ ] **Step 1: Viết test hỏng** (theo mẫu `jwt()` và `memoryStorage()` có sẵn, `http` là `vi.fn`):
  - `loginWithPassword stores session and returns saved returnTo`: http trả `{accessToken: jwt({sub:'u1', amr:['pwd'], perms:['x'], auth_time:1}), refreshToken:'r', tokenType:'Bearer', expiresIn:900}`.
    - `user.perms` là `['x']`, `authMethod()` là `'password'`.
    - Storage có `vsp.refresh === 'r'`.
    - Trả về đúng `returnTo` đã đặt trước bằng `vsp.returnTo`.
    - Body gửi đi có `channel: 'BO'`.
  - `loginWithPassword throws AuthHttpError with code and Retry-After`: http trả 429 body `{code:'IDN-4291'}` header `Retry-After: 300` → `code` là `'IDN-4291'`, `retryAfterSec` là `300`.
  - `stepUpWithPassword sends bearer and refreshes auth_time`.
  - `authMethod is sso for amr [fed, mfa]`.
  - `login mode redirects to /login and comes back`: `location.assign` (stub trên `globalThis`) được gọi với `'/login'`, và `vsp.returnTo` là trang hiện tại.
  - `logout calls API in login mode`.
- [ ] **Step 2:** `pnpm --filter @vsp/auth test` → FAIL.
- [ ] **Step 3: Cài đặt.** `RequireAuth` không đổi logic, vì `client.login()` tự rẽ nhánh theo mode. Cập nhật docblock của `AuthClient`.
- [ ] **Step 4:** chạy lại → PASS.
- [ ] **Step 5: Commit** `feat(auth): đăng nhập và step-up bằng mật khẩu`.

### Task 8: `LoginPage` và route `/login`

**Files:**
- Create: `packages/shell/src/LoginPage.tsx`; export trong `packages/shell/src/index.ts`
- Modify: `platform/console/src/App.tsx`, `products/ticket/backoffice/src/App.tsx` (thêm `{ path: '/login', element: <LoginPage /> }` ngoài `RequireAuth`)
- Modify: `platform/console/public/config.json` → `"auth": { "mode": "login", "methods": ["password"], "ssoChannel": "BO" }`
- Modify: `README.md` (đoạn auth local: `login` cần identity + `enable-staff-password.sh` + seed; muốn quay về không đăng nhập thì đặt `"mode": "dev"`)
- Test: `platform/console/src/modules/auth/loginPage.test.tsx` (dùng `test/server.ts` MSW và helper render của console)

**Interfaces:**
- Consumes: `useAuthClient`, `AuthHttpError` (Task 7), `authMethods`, `useRuntimeConfig` (Task 6).
- Produces:
  - `export function LoginPage(): JSX.Element`. Form có 2 trường "Mã nhân viên" và "Mật khẩu" (`PasswordInput`), một nút "Đăng nhập".
  - Nếu `authMethods` chứa `sso` thì có thêm nút phụ "Đăng nhập bằng SSO", gọi `client.loginUrl()` qua `location.assign`.
  - Thành công thì `navigate(returnTo, { replace: true })`.
  - Đã có user (đăng nhập rồi) thì chuyển ngay về `/`.
  - `export function loginErrorMessage(e: unknown): string`:

    | Lỗi | Thông điệp |
    |---|---|
    | `IDN-4011` | `"Mã nhân viên hoặc mật khẩu không đúng"` |
    | `IDN-4231` | `"Tài khoản tạm khoá, vui lòng thử lại sau"` |
    | `IDN-4291` | `"Thử lại sau {retryAfterSec} giây"`; không có `retryAfterSec` thì `"Thử lại sau ít phút"` |
    | `IDN-4031` | `"Đăng nhập bằng mật khẩu chưa được bật"` |
    | còn lại | `"Không đăng nhập được, vui lòng thử lại"` |

- [ ] **Step 1: Viết test hỏng:**
  - `logs in and navigates back`: MSW trả token → URL về `/`.
  - `shows wrong-credentials message on IDN-4011`.
  - `submits once on double click`: đếm request MSW bằng 1.
  - `shows SSO button only when methods include sso`.
  - Unit `loginErrorMessage`: đủ các mã trong bảng.
- [ ] **Step 2:** `pnpm --filter <tên package console> test` → FAIL.
- [ ] **Step 3: Cài đặt** theo Mantine và các trang có sẵn. Khi đang gửi thì nút ở trạng thái `loading`, chặn gửi trùng bằng `useRef`, giống `StepUpConfirmButton`.
- [ ] **Step 4:** chạy lại → PASS. Sau đó chạy `pnpm check:layers`.
- [ ] **Step 5: Commit** `feat(shell): trang đăng nhập mật khẩu`.

### Task 9: Step-up bằng mật khẩu trong console

**Files:**
- Modify: `platform/console/src/modules/StepUpNotice.tsx`
- Test: `platform/console/src/modules/identity/tests/stepUpNotice.test.tsx`

**Interfaces:**
- Consumes: `AuthClient.authMethod()`, `stepUpWithPassword` (Task 7), `loginErrorMessage` (Task 8). Mã `IDN-4014` dùng thông điệp riêng `"Mật khẩu không đúng"`.
- Produces: `StepUpNotice` giữ nguyên props (không có), nên `StepUpConfirmButton` không phải sửa.
  - `authMethod() === 'password'`: nút "Xác thực lại" mở `Modal` có `PasswordInput` và nút "Xác nhận". Thành công thì đóng modal, gọi `queryClient.invalidateQueries()`, và hiện lại form vì `isRecentAuth()` đã đúng.
  - Ngược lại: gọi `auth.stepUp(...)` như cũ.

- [ ] **Step 1: Viết test hỏng:**
  - `password session opens modal and re-authenticates in place`: MSW step-up trả token có `auth_time` mới → modal đóng, không có `location.assign`.
  - `shows error on IDN-4014`.
  - `sso session still redirects`: spy `stepUp` được gọi.
- [ ] **Step 2:** chạy test → FAIL.
- [ ] **Step 3:** Cài đặt.
- [ ] **Step 4:** `pnpm verify` → PASS.
- [ ] **Step 5: Commit** `feat(console): xác thực lại bằng mật khẩu`.

### Task 10: Thử end-to-end

- [ ] **Step 1:** Identity chạy local theo Task 5, bước 4.1–4.4.
- [ ] **Step 2:** Chạy frontend dev server, mở `http://localhost:5173` → tự chuyển sang `/login`. Đăng nhập `admin01`, rồi vào trang quản lý nhân viên. Danh sách phải tải được bằng quyền thật.
- [ ] **Step 3:** Kiểm step-up: chờ quá 10 phút sau khi đăng nhập (hoặc tạm đổi `STEP_UP_MAX_AGE_SEC` trong `auth-client.ts` thành 30 ở máy mình, không commit) → mở "Tạo nhân viên" → hiện modal mật khẩu → xác nhận → tạo được.
- [ ] **Step 4:** Đăng xuất → về `/login`. Sau đó đăng nhập sai 5 lần → hiện thông điệp tạm khoá.
- [ ] **Step 5:** Ghi kết quả vào mô tả PR. Không commit gì thêm nếu không có sửa đổi.
