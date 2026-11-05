# Phân quyền theo application — Implementation Plan

> **For agentic workers:** REQUIRED SUB-SKILL: Use superpowers:subagent-driven-development (recommended) or superpowers:executing-plans to implement this plan task-by-task. Steps use checkbox (`- [ ]`) syntax for tracking.

**Goal:** Thêm chiều application vào RBAC của identity-service (permission/role thuộc một application, mã `<app>.<resource>.<action>`), vai trò `APP_ACCESS_MANAGER` cấp quyền theo phạm vi application, seed quyền Notification Hub, endpoint `/me/authz`, và cập nhật spec Notification Hub sang SSO.

**Architecture:** Bảng `identity.application` + cột `application_id` trên `permission`/`role`, bất biến giữ bằng trigger. Quy tắc "ai được gán/duyệt role của application nào" nằm ở use case mới `AppAccessService` (module `rbac`), controller gọi nó sau khi `AdminPermissionGuard` kiểm step-up và quyền thô. Token giữ nguyên cấu trúc.

**Tech Stack:** Java 21, Spring Boot 4.1, JdbcClient, Flyway, PostgreSQL 16, JUnit 5 + AssertJ, Testcontainers, MockMvc.

**Spec:** `docs/superpowers/specs/2026-11-04-application-rbac-design.md` (đọc cùng plan này).

## Global Constraints

- Gói `vn.hsr.ticket.identity.<module>.<layer>`; module khác chỉ dùng gói `api`; lớp `application` không có annotation Spring, bean khai trong `IdentityBeans` (CLAUDE.md A.2).
- Không sửa migration đã áp dụng; tên `V<yyyyMMddHHmm>__identity_<mô_tả>.sql`; ràng buộc `pk_/fk_/uq_/ck_` (A.3).
- Lỗi nghiệp vụ `DomainException(IdentityError.X)`, thông điệp tiếng Việt không PII. Không thêm mã lỗi mới: dùng `FORBIDDEN` (IDN-4031), `VALIDATION_FAILED` (IDN-4222), `NOT_FOUND` (IDN-4041), `SCOPE_REQUIRED` (IDN-4221).
- Tên test tiếng Việt không dấu snake_case.
- Mã permission khớp `^[a-z][a-z0-9-]*\.[a-z][a-z0-9_]*\.[a-z][a-z0-9_]*$`; đoạn đầu = `application.app_code`.
- Thao tác admin có ghi dùng step-up (`requireRecent*`), thao tác đọc không cần.
- Đổi thiết kế thì sửa `CLAUDE.md` phần B/A.5 trong cùng commit.
- Kết thúc mỗi task: `mvn test` xanh; task có `*IntegrationTest` thì `mvn verify -Dit.test=<Tên>` xanh (cần Docker).

## Review Focus

1. `APP_ACCESS_MANAGER` có scope `["notification"]` cố gán `APP_ACCESS_MANAGER` hoặc `SYSTEM_ADMIN` (app `identity`) cho người khác → phải 403 (Task 4 `app_access_khong_cap_duoc_role_cua_identity`).
2. Scope `applications` là chuỗi `"notification"` thay vì mảng, hoặc mảng rỗng, hoặc chứa app lạ/`identity` khi gán `APP_ACCESS_MANAGER` → 422, không lưu (Task 4 `scope_applications_sai_dinh_dang_bi_tu_choi`).
3. Người có `app_access.approve` cho `notification` mở hàng chờ duyệt → chỉ thấy yêu cầu của `notification`, không thấy `ticket` (Task 5 `hang_cho_duyet_loc_theo_application`).
4. Role `APP_ACCESS_MANAGER` ở trạng thái `PENDING_MFA`/`REVOKED` vẫn còn dòng `user_role` → không được tính là có quyền (Task 4 `role_app_access_chua_active_khong_co_quyen`).
5. Migration chạy trên DB đã có seed cũ: mọi `role_permission` cũ còn nguyên, không permission nào còn mã cũ (Task 1 `doi_ma_permission_giu_nguyen_ma_tran`).

---

### Task 1: Migration application + đổi mã permission

**Files:**
- Create: `src/main/resources/db/migration/identity/V202611041000__identity_application.sql`
- Create: `src/test/java/vn/hsr/ticket/identity/rbac/infrastructure/ApplicationMigrationIntegrationTest.java`
- Modify: `CLAUDE.md` (A.5 dòng "Admin RBAC": thêm application; B.4.1 nhóm Phân quyền: thêm `application`)

**Interfaces:**
- Produces: bảng `identity.application(id, app_code, name_vi, status, created_at, updated_at, version)`; `permission.application_id`, `role.application_id` NOT NULL; app codes `identity`, `ticket`, `notification`, `file`.

- [ ] **Step 1: Viết integration test** (mẫu Flyway + Testcontainers như `SessionAndRoleJdbcIntegrationTest`)
  - `doi_ma_permission_giu_nguyen_ma_tran`: sau migrate, `SELECT count(*) FROM identity.permission WHERE permission_code !~ '^[a-z][a-z0-9-]*\.[a-z][a-z0-9_]*\.[a-z][a-z0-9_]*$'` = 0; role `COUNTER_AGENT` có đúng `{ticket.booking.view, ticket.booking.sell_counter, ticket.booking.change, ticket.ticket.reissue, ticket.refund.request, ticket.trip.view, ticket.pricing.view}`; `SYSTEM_ADMIN` có `{identity.user.manage, identity.role.approve, identity.policy.manage}`.
  - `role_thuoc_dung_application`: `SYSTEM_ADMIN`, `USER_ADMIN` → `identity`; mọi role còn lại của `ticket-staff` → `ticket`.
  - `permission_sai_tien_to_app_bi_tu_choi`: INSERT permission `ticket.x.view` với `application_id` của `notification` → ném lỗi (trigger).
  - `role_permission_khac_application_bi_tu_choi`: INSERT `role_permission(USER_ADMIN, ticket.booking.view)` → ném lỗi.
  - `ma_permission_hai_doan_bi_tu_choi`: INSERT `foo.bar` → vi phạm `ck_permission_permission_code`.
- [ ] **Step 2: Chạy** `mvn verify -Dit.test=ApplicationMigrationIntegrationTest -Dtest=none -Dsurefire.failIfNoSpecifiedTests=false` → FAIL (bảng chưa có).
- [ ] **Step 3: Viết migration**, theo thứ tự: tạo `application` (`uq_application_app_code`, `ck_application_app_code` regex `^[a-z][a-z0-9-]*$`, `ck_application_status IN ('ACTIVE','DISABLED')`); seed 4 app (`name_vi`: Identity Service, Ticket Platform, Notification Hub, File Storage); thêm cột nullable; `UPDATE permission` đổi mã đúng bảng 3.3 của spec (mã `identity.*` giữ nguyên; `identity.key.rotate` chỉ đổi nếu có); gán `application_id` theo đoạn đầu mã; gán `role.application_id` (`SYSTEM_ADMIN`, `USER_ADMIN` → identity, còn lại → ticket); `SET NOT NULL` + FK `fk_permission_application`, `fk_role_application`; `ck_permission_permission_code`; sửa `description_vi` của `ticket.campaign.manage` thành "Tạo, sửa, chạy chiến dịch marketing của Ticket"; hai trigger `BEFORE INSERT OR UPDATE`: trên `permission` (đoạn đầu mã = `app_code`), trên `role_permission` (role và permission cùng `application_id`).
- [ ] **Step 4: Chạy lại** lệnh Step 2 → PASS; `mvn test` → PASS.
- [ ] **Step 5: Commit** `feat(rbac): bảng application và mã permission <app>.<resource>.<action>`

### Task 2: Seed quyền Notification Hub và APP_ACCESS_MANAGER

**Files:**
- Create: `src/main/resources/db/migration/identity/V202611041100__identity_seed_notification_app_access.sql`
- Modify: `src/test/java/vn/hsr/ticket/identity/rbac/infrastructure/ApplicationMigrationIntegrationTest.java`
- Modify: `CLAUDE.md` (A.5 "Admin RBAC": liệt kê role mới)

**Interfaces:**
- Produces: permission `notification.{dashboard.view, message.view, message.resend, template.view, template.manage, channel.view, channel.manage, client.manage, alert.manage, audit.view}`, `identity.app_access.grant`, `identity.app_access.approve`, `identity.staff.view`; role (tenant `ticket-staff`) `NOTIFICATION_ADMIN` (sensitive), `NOTIFICATION_TEMPLATE_EDITOR`, `NOTIFICATION_SUPPORT`, `NOTIFICATION_AUDITOR`, `APP_ACCESS_MANAGER` (app `identity`, sensitive, `required_scope_keys = {applications}`).

- [ ] **Step 1: Thêm test** `seed_role_notification_dung_ma_tran`: ma trận bốn role Notification đúng bảng mục 4 của spec (ADMIN = cả 10; TEMPLATE_EDITOR = dashboard.view, template.view, template.manage; SUPPORT = dashboard.view, message.view, message.resend, template.view; AUDITOR = dashboard.view, message.view, template.view, channel.view, audit.view); `seed_app_access_manager`: `APP_ACCESS_MANAGER` sensitive, scope keys `{applications}`, permission `{identity.app_access.grant, identity.app_access.approve, identity.staff.view}`.
- [ ] **Step 2: Chạy** test → FAIL.
- [ ] **Step 3: Viết migration** theo mẫu `V202610221000` (`ON CONFLICT DO NOTHING`), mô tả tiếng Việt lấy từ bảng mục 4 của spec.
- [ ] **Step 4: Chạy** test → PASS.
- [ ] **Step 5: Commit** `feat(rbac): seed quyền Notification Hub và APP_ACCESS_MANAGER`

### Task 3: Domain mang application

**Files:**
- Create: `src/main/java/vn/hsr/ticket/identity/rbac/domain/Application.java`, `.../rbac/domain/ApplicationRepository.java`, `.../rbac/infrastructure/persistence/JdbcApplicationRepository.java`, `.../rbac/api/ApplicationView.java`
- Modify: `.../rbac/domain/Role.java`, `.../rbac/infrastructure/persistence/JdbcRoleRepository.java`, `.../rbac/api/RoleView.java`, `AssignmentRequestView.java`, `RecertificationDueView.java`, `AuthzContextView.java` (`RoleGrant`), `.../rbac/application/RbacService.java` (điền trường mới), `IdentityBeans.java`
- Modify (compile): `src/test/.../rbac/RbacServiceTest.java`, `support/Fakes.java`, `security/SecurityChainTest.java` và mọi chỗ `new Role(`/`new RoleGrant(`
- Test: `src/test/.../session/infrastructure/SessionAndRoleJdbcIntegrationTest.java` (thêm ca)

**Interfaces:**
- Produces:
  - `record Application(int id, String code, String nameVi, boolean active)`
  - `interface ApplicationRepository { Optional<Application> findByCode(String code); List<Application> findAll(); }`
  - `record Role(int id, int tenantId, String code, boolean sensitive, List<String> requiredScopeKeys, Set<String> permissions, String application)` — `application` là `app_code`, thêm ở **cuối**.
  - `record ApplicationView(String code, String nameVi)`
  - Thêm trường cuối `String application` vào `RoleView`, `AssignmentRequestView`, `RecertificationDueView`, `AuthzContextView.RoleGrant`.

- [ ] **Step 1: Test** `jdbc_role_doc_duoc_application` trong integration test: `JdbcRoleRepository.findByCode(staffTenant, "NOTIFICATION_SUPPORT")` → `application = "notification"`; `JdbcApplicationRepository.findByCode("file")` → `active = true`.
- [ ] **Step 2: Chạy** → FAIL (compile).
- [ ] **Step 3: Cài đặt**: `JdbcRoleRepository.map` join `identity.application` lấy `app_code`; `RbacService` điền `application` vào các view (`listRoles`, `pendingRequests`, `recertificationDue`, `authzContext`); sửa các test cho biên dịch (role giả trong `RbacServiceTest`: `COUNTER`, `OPS_VIEWER`, `REPORT_VIEWER` → `"ticket"`, `ADMIN` → `"identity"`).
- [ ] **Step 4: Chạy** `mvn test` và integration test → PASS.
- [ ] **Step 5: Commit** `feat(rbac): role và view mang application`

### Task 4: Quy tắc cấp quyền theo application (AppAccessService)

**Files:**
- Create: `src/main/java/vn/hsr/ticket/identity/rbac/api/AppAccessApi.java`, `.../rbac/application/AppAccessService.java`
- Modify: `.../rbac/application/RbacService.java` (`assign`: kiểm scope `applications`), `IdentityBeans.java`
- Test: `src/test/java/vn/hsr/ticket/identity/rbac/AppAccessServiceTest.java`, `RbacServiceTest.java`

**Interfaces:**
- Consumes: `RoleRepository`, `RbacRepository`, `ApplicationRepository`, `TenantApi` (Task 3).
- Produces:
```java
public interface AppAccessApi {
    String GLOBAL_GRANT = "identity.user.manage", GLOBAL_APPROVE = "identity.role.approve";
    String APP_GRANT = "identity.app_access.grant", APP_APPROVE = "identity.app_access.approve";
    String STAFF_VIEW = "identity.staff.view", SCOPE_KEY = "applications", ALL = "*";
    enum Action { GRANT, APPROVE }
    /** Ném FORBIDDEN nếu caller không được làm action trên role (tenant, roleCode) cho targetUserId. */
    void requireForRole(UUID caller, String tenantCode, String roleCode, UUID targetUserId, Action action);
    /** APPROVE trên role của yêu cầu; NOT_FOUND nếu không có yêu cầu. */
    void requireForRequest(UUID caller, UUID requestId);
    /** Mã application caller làm được action; có quyền GLOBAL thì gồm mọi app ACTIVE (kể cả identity). */
    Set<String> applications(UUID caller, Action action);
}
```

Quy tắc (spec 5.2): quyền của caller tính từ `repository.findActiveByUser(caller)` (chỉ ACTIVE), từng role với scope riêng của nó (không dùng `attrs` gộp). App `identity` chỉ đi đường GLOBAL. App khác: GLOBAL hoặc role có APP_* với `scope.applications` chứa app hoặc `"*"`. GRANT cho app `DISABLED` → `VALIDATION_FAILED`. Caller chỉ có quyền qua đường APP_* và `targetUserId.equals(caller)` → `FORBIDDEN`.

- [ ] **Step 1: Viết test** (fake repo trong bộ nhớ như `RbacServiceTest`), mỗi ca một phương thức:
  - `user_admin_cap_duoc_moi_application` (GLOBAL_GRANT → GRANT `NOTIFICATION_SUPPORT` OK, `SYSTEM_ADMIN` OK)
  - `user_admin_khong_duyet_duoc` (chỉ GLOBAL_GRANT → APPROVE `NOTIFICATION_ADMIN` FORBIDDEN)
  - `app_access_cap_duoc_trong_pham_vi` (scope `["notification"]` → GRANT `NOTIFICATION_SUPPORT` OK)
  - `app_access_ngoai_pham_vi_bi_tu_choi` (scope `["notification"]` → GRANT role `ticket` FORBIDDEN)
  - `app_access_sao_khong_gom_identity` (scope `["*"]` → GRANT `USER_ADMIN` FORBIDDEN, GRANT `COUNTER_AGENT` OK)
  - `app_access_khong_cap_duoc_role_cua_identity` (GRANT `APP_ACCESS_MANAGER` FORBIDDEN)
  - `app_access_khong_tu_cap_cho_minh` (target = caller → FORBIDDEN; với GLOBAL_GRANT thì OK)
  - `role_app_access_chua_active_khong_co_quyen` (user_role `PENDING_MFA` → FORBIDDEN)
  - `application_tat_khong_gan_moi_duoc` (app `file` DISABLED → `VALIDATION_FAILED`)
  - `applications_tra_dung_tap` (scope `["notification","file"]` → `{"notification","file"}`; GLOBAL → mọi app ACTIVE)
  - Trong `RbacServiceTest`: `scope_applications_sai_dinh_dang_bi_tu_choi` — gán `APP_ACCESS_MANAGER` với scope `{"applications":"notification"}`, `{"applications":[]}`, `{"applications":["identity"]}`, `{"applications":["khong-co"]}` đều `VALIDATION_FAILED`; `["notification"]` và `["*"]` hợp lệ.
- [ ] **Step 2: Chạy** `mvn test -Dtest='AppAccessServiceTest,RbacServiceTest'` → FAIL.
- [ ] **Step 3: Cài đặt** `AppAccessService implements AppAccessApi` và kiểm scope trong `RbacService.assign` khi `role.requiredScopeKeys()` chứa `applications` (giá trị phải là mảng chuỗi không rỗng, mỗi phần tử là `"*"` hoặc `app_code` ACTIVE khác `identity`; `RbacService` nhận thêm `ApplicationRepository`). Khai bean trong `IdentityBeans`.
- [ ] **Step 4: Chạy** lại → PASS; `mvn test -Dtest='ArchitectureTest,ModulithTest'` → PASS.
- [ ] **Step 5: Commit** `feat(rbac): APP_ACCESS_MANAGER cấp quyền theo phạm vi application`

### Task 5: API quản trị theo application

**Files:**
- Modify: `src/main/java/vn/hsr/ticket/identity/shared/infrastructure/security/AdminPermissionGuard.java`, `.../rbac/infrastructure/web/AdminRbacController.java`, `.../staffbroker/infrastructure/web/AdminStaffController.java`
- Test: `src/test/java/vn/hsr/ticket/identity/security/SecurityChainTest.java`
- Modify: `CLAUDE.md` (A.5 "Admin RBAC", "Danh bạ nhân viên"; B.8.2 thêm `GET /api/v1/admin/applications`, `?app=`)

**Interfaces:**
- Consumes: `AppAccessApi` (Task 4), `ApplicationRepository` qua một phương thức mới `List<ApplicationView> RbacApi.applications()` (chỉ ACTIVE).
- Produces:
  - `UUID AdminPermissionGuard.requireAny(Jwt jwt, String... permissions)` và `UUID requireRecentAny(Jwt jwt, String... permissions)` (có ít nhất một permission; `requireRecentAny` thêm kiểm `auth_time` như `requireRecent`).
  - `GET /api/v1/admin/applications` → `List<ApplicationView>` lọc theo `appAccess.applications(caller, GRANT) ∪ applications(caller, APPROVE)`.
  - `GET /api/v1/admin/role-matrix?app=` lọc theo app và `applications(caller, GRANT)`.

Ánh xạ endpoint:
| Endpoint | Guard | Kiểm thêm |
|---|---|---|
| `PUT /users/{id}/roles`, `DELETE .../roles/{roleCode}` | `requireRecentAny(USER_MANAGE, APP_GRANT)` | `requireForRole(caller, staffTenant, roleCode, userId, GRANT)` |
| `GET /role-matrix`, `POST /users/{id}/simulate` | `requireAny(USER_MANAGE, APP_GRANT)` | role-matrix lọc như trên; simulate giữ `USER_MANAGE` |
| `GET /role-assignments`, `GET /role-recertifications` | `requireAny(ROLE_APPROVE, APP_APPROVE)` | lọc theo `applications(caller, APPROVE)` |
| `POST /role-assignments/{id}/approve`, `/reject` | `requireRecentAny(ROLE_APPROVE, APP_APPROVE)` | `requireForRequest(caller, id)` |
| `POST /users/{id}/roles/{roleCode}/recertify` | `requireRecentAny(ROLE_APPROVE, APP_APPROVE)` | `requireForRole(..., APPROVE)` |
| `GET /api/v1/admin/users` | `requireAny(USER_MANAGE, STAFF_VIEW)` | — |
| `POST /api/v1/admin/users` | giữ `requireRecent(USER_MANAGE)` | — |

- [ ] **Step 1: Thêm test MockMvc** vào `SecurityChainTest` (mock `AppAccessApi`/`RbacApi` như các test admin hiện có): `app_access_gan_vai_tro_goi_kiem_pham_vi` (verify `requireForRole(..., GRANT)`), `app_access_ngoai_pham_vi_tra_403` (mock ném FORBIDDEN → 403 `IDN-4031`), `staff_view_tim_duoc_nhan_vien_nhung_khong_tao_duoc` (GET 200, POST 403), `hang_cho_duyet_loc_theo_application` (hai yêu cầu `notification`/`ticket`, caller APPROVE chỉ `notification` → JSON một phần tử), `danh_sach_application_cua_nguoi_goi`; giữ xanh `admin_quyen_manage_khong_duoc_duyet_vai_tro`.
- [ ] **Step 2: Chạy** `mvn test -Dtest=SecurityChainTest` → FAIL.
- [ ] **Step 3: Cài đặt** theo bảng trên.
- [ ] **Step 4: Chạy** `mvn test` → PASS.
- [ ] **Step 5: Commit** `feat(rbac): API admin kiểm quyền theo application`

### Task 6: `GET /api/v1/me/authz?app=` và cảnh báo token phình

**Files:**
- Create: `src/main/java/vn/hsr/ticket/identity/rbac/infrastructure/web/MeAuthzController.java`
- Modify: `src/main/java/vn/hsr/ticket/identity/token/infrastructure/rbac/RbacStaffClaimsAdapter.java`, `IdentitySecurityConfig.java` (nếu cần cho phép route), `CLAUDE.md` (B.8.1 thêm endpoint; B.5.1 ghi chú `perms` có tiền tố app, ngưỡng 200)
- Test: `SecurityChainTest.java`, `src/test/java/vn/hsr/ticket/identity/token/StaffTokenClaimsTest.java`

**Interfaces:**
- Consumes: `RbacApi.authzContext(UUID)` với `RoleGrant.application` (Task 3).
- Produces: `GET /api/v1/me/authz?app=<code>` (bắt buộc `app`) → `{application, roles[], permissions[], scope}`: chỉ `RoleGrant` có `application == app`; `permissions` hợp các role đó, sắp xếp; `scope` gộp scope các role đó (cùng cách `normalize` của `RbacService`). Token không thuộc realm `ticket-staff` (so `jwt.getIssuer()` với issuer của tenant `identity.staff-tenant` qua `TenantApi`) → 403 `IDN-4031`. `Cache-Control: no-store`.

- [ ] **Step 1: Test** `me_authz_chi_tra_quyen_cua_app` (context có role `notification` và `ticket`, `?app=notification` → chỉ quyền `notification.*`), `me_authz_token_khach_tra_403`, `me_authz_thieu_app_tra_422`; trong `StaffTokenClaimsTest`: `claims_vuot_200_permission_van_cap_va_ghi_canh_bao` (201 permission → token vẫn cấp đủ 201).
- [ ] **Step 2: Chạy** → FAIL.
- [ ] **Step 3: Cài đặt** controller; `RbacStaffClaimsAdapter` log WARN (không PII, chỉ `userId` và số lượng) khi `perms.size() > 200`.
- [ ] **Step 4: Chạy** `mvn verify` → PASS toàn bộ.
- [ ] **Step 5: Commit** `feat(rbac): /me/authz theo application`

### Task 7: Cập nhật spec Notification Hub sang SSO + permission

`notification-hub/` không phải git repo: chỉ sửa tài liệu, không commit ở đó.

**Files (trong `/Users/tigerpro/Documents/SA/vinspeed/notification-hub/specs/001-notification-hub/`):**
- Modify: `research.md` (R12), `data-model.md` (bỏ `OperatorRole`, `pnh_operators`), `plan.md` (bỏ dòng "Operator SSO… deferred"), `tasks.md` (T025, T029, T039, T040, T048, T049, T159), `quickstart.md` (bảng Operators), `contracts/console-api.openapi.yaml` (bỏ `/auth/login|logout`, `GET /me` trả permission, mỗi operation ghi `x-required-permission`), `technical-input.md` (dòng role của operator)

Nội dung chốt (spec mục 7):
- Console API là resource server: kiểm JWT bằng JWKS `/t/ticket-staff/.well-known/jwks.json`, `iss` = issuer `ticket-staff`, `aud = ticket-platform`, `exp`. Console đi qua api-gateway như route backoffice nên gateway kiểm denylist (`sid`/`uid`); không gọi introspect.
- Mỗi endpoint `/console/api/**` gắn một permission `notification.*` (method security, `hasAuthority` từ claim `perms`); endpoint đọc dùng `*.view`, ghi dùng `*.manage`; dashboard `notification.dashboard.view`; audit log `notification.audit.view`.
- Đăng nhập: SPA chuyển tới `/backoffice/v1/auth/sso/login?channel=BO` của Identity, nhận token qua `/backoffice/v1/auth/sso/exchange`; bỏ session cookie `PNH_SESSION`/CSRF (API stateless bearer).
- Frontend: `RequirePermission` thay `RequireRole`; navbar lọc theo permission.
- Audit `actor` = `sub` của token (`staff:<uuid>`).
- Local: chạy identity-service local (profile `local`) làm issuer; quickstart hướng dẫn seed một nhân viên và gán role bằng SQL.
- `message.resend`, `client.manage`: ghi là permission dành sẵn, chưa có endpoint.

- [ ] **Step 1: Sửa các file trên**.
- [ ] **Step 2: Kiểm** `grep -rn -E "pnh_operators|TEMPLATE_EDITOR|SUPPORT_VIEWER|PNH_SESSION|admin123" notification-hub/specs` → không còn kết quả (trừ ghi chú lịch sử nếu có).
- [ ] **Step 3: Báo lại** danh sách file đã sửa (không commit).
