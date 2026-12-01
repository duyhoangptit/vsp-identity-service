# Đăng nhập nhân viên bằng mã NV + mật khẩu (identity-service ↔ vsp-frontend console)

Ngày: 2026-12-01 · Phạm vi: `vsp-identity-service` và `vsp-frontend` (`packages/auth`, `packages/config`, `platform/console`)

## 1. Mục đích

- Chạy được end-to-end ở local với token nhân viên thật (JWT realm `ticket-staff`, quyền thật, step-up thật) mà
  không cần authentik. Hiện console local chạy `auth.mode: "dev"`: user giả có quyền `*`, không có token, backend tắt
  security.
- Mở cho realm nhân viên **nhiều phương thức đăng nhập**. SSO (authentik) vẫn là đường chính. Mật khẩu là phương thức
  thứ hai, bật hay tắt bằng policy của realm, không cần sửa code khi triển khai.

## 2. Mục tiêu / Không làm / Không được xảy ra

**Mục tiêu**
- Identity:
  - `POST /backoffice/v1/auth/login` (mã NV + mật khẩu → `TokenPair`).
  - `POST /backoffice/v1/auth/step-up/password` (nhập lại mật khẩu).
  - Khối policy `password`.
  - Cờ cấu hình `counts-as-mfa` cho local.
  - Script seed admin.
- Console:
  - Trang `/login` (form mật khẩu, thêm nút SSO nếu có).
  - Step-up bằng modal nhập mật khẩu khi phiên đăng nhập bằng mật khẩu.
  - Chế độ `auth.mode: "login"`.

**Không làm (lần này)**
- MFA cho đăng nhập mật khẩu (TOTP...). Người dùng quyết định tạm chưa cần.
- Quản lý mật khẩu trên giao diện: admin đặt hoặc reset, nhân viên đổi hoặc quên mật khẩu.
- Hướng tương lai, đã ghi nhận nhưng chưa làm: khi admin tạo tài khoản nhân viên, hệ thống tự sinh mật khẩu mặc định,
  gửi cho nhân viên và bắt đổi ở lần đăng nhập đầu (cờ `changeRequired` của `PasswordCredential` đã có sẵn). Chưa làm
  vì hiện các hệ thống onboard nhân viên qua SSO bên thứ ba (authentik), không còn tạo tài khoản credential thủ công.
- Đổi luồng SSO hiện có hoặc chế độ `dev` của console.
- Sản phẩm `products/ticket/backoffice`: chỉ hưởng thay đổi từ `@vsp/auth`, không thêm màn riêng.

**Không được xảy ra**
- Lộ mã NV nào tồn tại: sai mã, sai mật khẩu hay tài khoản chưa có mật khẩu đều trả cùng `IDN-4011`, thời gian xử lý
  tương đương (băm giả bằng `credentials.burn`).
- Đăng nhập mật khẩu kích hoạt vai trò nhạy cảm `PENDING_MFA` ở môi trường thật.
- Mật khẩu, mã NV hoặc token xuất hiện trong log, `toString()` của DTO hay thông điệp lỗi.
- Console lưu access token ngoài bộ nhớ, hoặc lưu refresh token ngoài `sessionStorage` (giữ như `AuthClient` hiện tại).
- Làm vỡ đăng nhập SSO, step-up SSO hoặc test hiện có.

## 3. Ràng buộc (từ code hiện tại)

- **Nhân viên:**
  - Định danh bằng `staff_profile.employeeCode`, tra qua `StaffProfileRepository.findUserIdByEmployeeCode`.
  - Tài khoản thuộc tenant `ticket-staff` (`identity.staff-tenant`).
  - Chuẩn hoá mã bằng `StaffNames.employeeCode`.
- **`CredentialService`** (`hash`, `store`, `verify`, `burn`) không gắn với realm nào:
  - Argon2id, mật khẩu 10–128 ký tự.
  - Khoá 15 phút sau 5 lần sai (theo `userId`).
  - Bulkhead giới hạn số lần băm chạy đồng thời.
- **Phiên và token:**
  - `SessionApi.open(OpenSessionCommand(userId, tenantId, channel, deviceRef, amr, level, absoluteTtl))`.
  - `TokenApi.issue(session, acr)` đưa `acr`, `amr`, `auth_time` vào JWT (`NimbusAccessTokenIssuer`).
  - `SessionApi.reauthenticate(sessionId)` đẩy `auth_time` lên.
- **Policy `ticket-staff`:**
  - `session.absoluteTtl: 8h`, `stepUp.maxAge: 10m`.
  - `sso.requireAmr: [mfa]`.
  - Vai trò nhạy cảm vào `PENDING_MFA` cho tới khi có phiên MFA (`RbacApi.activatePendingMfa`, hiện chỉ luồng SSO gọi).
  - Policy là YAML trong bảng `tenant_policy`, đọc bằng `YamlPolicyParser` thành `TenantPolicy`.
- **Luồng SSO làm mẫu (`StaffBrokerService.completeLogin`):**
  - Kiểm tài khoản `active`.
  - `sessions.open(..., List.of("fed","mfa"), 2, ttl)`, `accounts.recordLogin`.
  - Ghi outbox `LOGIN_SUCCEEDED` với `LoginSucceededPayload(..., method "sso", ...)`.
  - Token phát bằng `tokens.issue(session, "2")`.
- **Console:**
  - `AuthClient` (`packages/auth`) chỉ biết hai mode `sso` và `dev` (`runtime-config.ts` validate đúng hai giá trị này).
  - `RequireAuth` gọi `client.login()` (redirect SSO).
  - `StepUpNotice` gọi `client.stepUp()` (redirect).
  - Refresh và logout dùng `/api/v1/auth/refresh`, `/api/v1/auth/logout`, dùng chung với luồng mật khẩu.
- **Lỗi identity:** problem+json `IDN-*`. Liên quan: `4011` sai thông tin, `4231` khoá, `4291` rate limit, `4222`
  validate, `4031` cấm (password tắt), `4013` phiên bị thu hồi.

## 4. Các hướng đã cân nhắc

1. **Đăng nhập mật khẩu cho nhân viên ngay trong identity** (đã chọn). Thật sự thêm được một phương thức, bật hay tắt
   theo policy, tái dùng phần lõi mật khẩu đã có.
2. Chạy một OIDC IdP nhẹ khác (Keycloak hoặc mock-oauth2) ở local. Gần như không phải sửa code, nhưng vẫn chỉ là SSO,
   không thêm phương thức đăng nhập nào.
3. Endpoint cấp token giả, chỉ bật ở profile local. Nhanh nhưng là đồ bỏ đi, không kiểm thử được luồng thật.

Người dùng chọn hướng 1, tạm chưa cần MFA, và chỉ đặt mật khẩu bằng script seed (chưa có giao diện quản lý mật khẩu).

## 5. Thiết kế

### 5.1 Policy và cấu hình

- `TenantPolicy` thêm `Password(boolean enabled)`. `YamlPolicyParser` đọc khối `password.enabled`. Giá trị mặc định
  khi policy không khai:
  - `STAFF`: `false`.
  - `CUSTOMER`: không dùng khối này, luồng mật khẩu khách giữ nguyên.
- **Không có migration bật password** (người dùng chốt: chỉ bật ở local). Môi trường thật giữ mặc định `false` cho
  tới khi admin chủ động đề xuất và duyệt một bản policy có `password.enabled: true` qua luồng bốn mắt.
- Local bật bằng script `deploy/local/enable-staff-password.sh`, cùng kiểu với `seed-sso.sh` (`docker compose exec
  postgres psql`). Script đổi trực tiếp bằng SQL, không qua bốn mắt; A.5 đã cho phép cách này ở máy dev.
  - Dựa trên bản ACTIVE hiện hành của `ticket-staff` (realm đã ở seed v2), không dựa trên v1.
  - Nếu YAML đã có `password:` thì dừng, báo "đã bật" (idempotent).
  - Nếu chưa có, trong một transaction:
    - Chèn bản `max(version)+1` với YAML của bản ACTIVE nối thêm `password:\n  enabled: true\n`.
    - Bản cũ chuyển `ARCHIVED`, bản mới `ACTIVE`.
  - Tôn trọng ràng buộc bảng (`ck_tenant_policy_four_eyes`, chỉ mục bản nháp). Người làm xem cách
    `PolicyAdminService.approve` và các seed trước làm, rồi làm theo y như vậy.
  - Cache policy 60 giây nên không cần khởi động lại identity.
- Khối `password` của realm khách (`minLength`...) vẫn chưa được engine đọc. Parser chỉ thêm `password.enabled`, các
  khoá khác trong khối được bỏ qua như trước.
- Cấu hình `identity.staff-password.counts-as-mfa`:
  - Mặc định `false`. `application-local.yml` đặt `true`.
  - Khi `true`, đăng nhập bằng mật khẩu xử lý như phiên MFA: gọi `rbac.activatePendingMfa`, `amr: [pwd, mfa]`,
    level 2, acr `"2"`.
  - Khi `false`: `amr: [pwd]`, level 1, acr `"1"`, không kích hoạt vai trò `PENDING_MFA`.
  - Khi khởi động với cờ `true`, log WARN một dòng (không kèm dữ liệu nhạy cảm) để không vô tình bật ở môi trường thật.

### 5.2 `POST /backoffice/v1/auth/login`

Body: `{employeeCode, password, channel?}`. `channel` thuộc `BO | POS`, mặc định `BO`. DTO có `toString()` che dữ
liệu như `PasswordLoginBody`. Endpoint `permitAll`, nằm trong nhóm matcher `/backoffice/v1/auth/**` hiện có (thêm
matcher riêng nếu nhóm đó đang chỉ khớp `/sso/**`).

Xử lý, đặt trong `staffbroker` (service mới `StaffPasswordLoginService`, cạnh `StaffBrokerService`; người làm có thể
gộp nếu gọn hơn):
1. Rate limit theo IP và theo mã NV, cùng mức với login khách: 30 lần / 5 phút theo IP, 10 lần / 15 phút theo mã.
   Vượt thì trả `IDN-4291` kèm `Retry-After`.
2. Policy `password.enabled == false` → `IDN-4031`.
3. Chuẩn hoá mã NV → tìm `userId`. Không thấy, hoặc user chưa có mật khẩu (`credentials.hasPassword`) → gọi
   `credentials.burn(password)` rồi trả `IDN-4011`.
4. `credentials.verify(userId, password)`. Sai → `IDN-4011`. Đang bị khoá → `IDN-4231`, đúng như `verify` đang ném.
5. Tài khoản không `active` → `IDN-4231` (chỉ lộ sau khi mật khẩu đúng, giống luồng khách).
6. Trong `unitOfWork`:
   - Nếu `counts-as-mfa` thì gọi `activatePendingMfa`.
   - `sessions.open(...)` với amr và level theo 5.1, TTL theo `policy.session().absoluteTtl()` (dự phòng 8 giờ).
   - `accounts.recordLogin`.
   - outbox `LOGIN_SUCCEEDED` với method `"pwd"`.
7. Đăng nhập thất bại ghi sự kiện `LOGIN_FAILED` giống `AuthService.loginFailed` nếu dùng lại được qua API công khai
   của module `auth`. Nếu không dùng lại được thì bỏ qua, ghi TODO.
8. Trả `200 TokenPair` (`tokens.issue(session, acr)`).

### 5.3 `POST /backoffice/v1/auth/step-up/password`

- Cần Bearer. Body `{password}`.
- Lấy `sid` và `sub` từ JWT, kiểm phiên đang active và thuộc `ticket-staff`, giống `beginStepUp`.
- Policy password tắt → `IDN-4031`.
- `credentials.verify(sub, password)`: sai → `IDN-4014`; bị khoá → `IDN-4231`.
- `sessions.reauthenticate(sid)` (false → `IDN-4013`), ghi outbox `LOGIN_SUCCEEDED` method `"pwd"`.
- Trả `200 TokenPair` mới phát từ phiên, để console có ngay `auth_time` mới mà không phải chờ refresh. Nếu `TokenApi`
  phát lại từ phiên mà không đổi refresh token thì trả access token mới cùng refresh token cũ (người làm chọn theo
  API hiện có).

### 5.4 Script seed

`deploy/local/seed-staff-admin.sh <employeeCode> <displayName>`:
- Đọc mật khẩu từ biến `STAFF_PASSWORD`, hoặc hỏi ẩn bằng `read -s`. Không in ra màn hình.
- Không băm mật khẩu bằng SQL: Argon2 phải do app tính.

Cách làm đề xuất: một `ApplicationRunner` chỉ bật ở profile `local` khi có biến `IDENTITY_SEED_STAFF_ADMIN_CODE`,
`IDENTITY_SEED_STAFF_ADMIN_NAME`, `IDENTITY_SEED_STAFF_ADMIN_PASSWORD`. Runner này làm idempotent:
- `StaffDirectoryApi.provision`, bỏ qua nếu mã đã có.
- `credentials.store(hash(...))`.
- Gán `SYSTEM_ADMIN` ở trạng thái ACTIVE qua API rbac nếu có đường gán trực tiếp. Nếu không có thì dùng SQL cập nhật
  trạng thái, ghi rõ chỉ dành cho local.

Script chỉ set các biến đó rồi gọi lệnh chạy app (hoặc hướng dẫn trong README).

### 5.5 Console (`vsp-frontend`)

- **`runtime-config.ts`:** `auth.mode` nhận thêm `'login'`; thêm `auth.methods?: ('password' | 'sso')[]` (mặc định
  `['password']` khi mode `login`). Cập nhật validate.
- **`AuthClient`:**
  - `loginWithPassword(employeeCode, password)` → `POST /backoffice/v1/auth/login` → `setSession`.
  - `stepUpWithPassword(password)` → `POST /backoffice/v1/auth/step-up/password` → `setSession`.
  - `authMethod()` đọc `amr` từ access token: có `pwd` thì là `'password'`, còn lại là `'sso'`.
  - `logout` gọi API cho cả mode `sso` và `login`.
  - `login(returnTo)`:
    - mode `login`: lưu `returnTo` rồi điều hướng tới `/login`, không redirect ra ngoài.
    - mode `sso`: giữ nguyên.
- **`@vsp/auth`** export thêm `LoginPage` (Mantine). Trang gồm:
  - Form mã NV + mật khẩu, nút submit chặn bấm hai lần.
  - Nút "Đăng nhập bằng SSO" nếu `methods` chứa `sso`.
  - Lỗi phân nhánh theo `code`: `4011` "Mã nhân viên hoặc mật khẩu không đúng"; `4231` tạm khoá; `4291` thử lại sau.
    Lỗi khác hiện `ProblemAlert`.
  - Đăng nhập xong quay lại `returnTo`.

  `platform/console/src/App.tsx` và `products/ticket/backoffice/src/App.tsx` thêm route `/login`.
- **`StepUpNotice`:** nếu `authMethod() === 'password'` thì nút "Xác thực lại" mở modal nhập mật khẩu
  (`stepUpWithPassword`), xong thì đóng và giữ nguyên trang. Ngược lại vẫn `stepUp()` qua SSO như cũ.
  `StepUpConfirmButton` dùng `StepUpNotice` nên tự hưởng thay đổi.
- **`platform/console/public/config.json`** (local): `"auth": {"mode": "login", "methods": ["password"], "ssoChannel": "BO"}`.
  Ghi trong README cách quay về `dev`.
- Type API: nếu `packages/api-identity` sinh từ OpenAPI thì sinh lại. Nếu không thì khai type tay trong `auth-client.ts`
  như `TokenPair` hiện tại.

### 5.6 Kiểm thử

- **Identity:**
  - Unit test service: đăng nhập đúng; sai mã / sai mật khẩu / chưa có mật khẩu đều cùng `IDN-4011` và đều gọi
    `burn` hoặc `verify`; khoá; tài khoản inactive; policy tắt → 403; `counts-as-mfa` true/false cho amr, level,
    `activatePendingMfa`.
  - Step-up: đúng, sai, phiên khác realm.
  - `SecurityChainTest`: `/backoffice/v1/auth/login` không cần token; step-up password cần token.
  - `YamlPolicyParser` đọc khối `password`.
- **Frontend (`auth.test.ts` + test console):**
  - `loginWithPassword` và `stepUpWithPassword` lưu session.
  - `authMethod` theo `amr`.
  - `RequireAuth` ở mode `login` điều hướng tới `/login`.
  - `LoginPage` hiện đúng lỗi theo mã.
  - `StepUpNotice` chọn modal hay redirect theo phương thức đăng nhập.
- **Thử tay end-to-end:**
  1. `enable-staff-password.sh`, seed admin.
  2. Console `mode: login` → đăng nhập.
  3. Mở trang quản lý nhân viên (quyền thật).
  4. Chờ quá 10 phút hoặc chỉnh `auth_time` → step-up bằng mật khẩu → thao tác nhạy cảm thành công.
- Chạy đủ bộ test của cả hai repo: identity `mvn verify` (gồm ArchUnit, Modulith, migration trên DB sạch); frontend
  theo script test của workspace.

### 5.7 Tài liệu

Theo CLAUDE.md của identity, cùng commit với code:
- A.5: thêm dòng "Mật khẩu nhân viên". Sửa dòng "Policy engine" (đang đọc thêm `password.enabled`) và dòng
  "Step-up `USER_ADMIN`" (thêm đường mật khẩu).
- B.8.2: thêm hai endpoint.
- B.6: ghi chú khối `password.enabled` (mặc định `false` cho realm nhân viên, local bật bằng script).
- B.0/B.1 mục 4: ghi rằng SSO là đường chính, mật khẩu là phương thức thứ hai do policy bật.

Nếu module có `package-info` hay ArchUnit giới hạn phụ thuộc của `staffbroker`, thêm `credential.api` vào danh sách
được phép.

## 6. Quyết định của tôi (người dùng có thể sửa)

- (Người dùng chốt) Policy mặc định cho STAFF là `password.enabled: false`. Không có migration bật; local bật bằng
  `enable-staff-password.sh`. Môi trường thật bật bằng luồng đề xuất và duyệt policy khi cần.
- Cờ `counts-as-mfa` là cấu hình ứng dụng (chỉ local bật), không nằm trong policy DB, để không thể vô tình bật ở môi
  trường thật qua giao diện quản trị policy.
- Đăng nhập bằng mã NV (không dùng email hay username), vì đó là định danh nhân viên đang có trong identity.
- Step-up bằng mật khẩu trả `TokenPair` mới ngay, không redirect.
- Seed bằng runner trong app (profile local), vì SQL không băm Argon2 được.
- Service mới đặt trong module `staffbroker`.

## 7. Để người làm tự quyết

- Tên class, cách tách service và controller trong `staffbroker`.
- Câu chữ tiếng Việt trên trang đăng nhập và modal step-up.
- Bố cục `LoginPage` (theo Mantine và các trang có sẵn).
