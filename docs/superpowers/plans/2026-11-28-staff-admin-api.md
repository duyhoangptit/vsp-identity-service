# API quản trị nhân viên, vai trò và mã quyền — Implementation Plan

> **For agentic workers:** REQUIRED SUB-SKILL: Use superpowers:subagent-driven-development (recommended) or superpowers:executing-plans to implement this plan task-by-task. Steps use checkbox (`- [ ]`) syntax for tracking.

**Goal:** Bổ sung API admin cho màn quản lý nhân viên, vai trò, mã quyền của Platform Console (spec 5.1–5.15).

**Architecture:** Mở rộng module `rbac` (vai trò, mã quyền, yêu cầu gán, cờ duyệt chéo), `staffbroker` (danh bạ, chi tiết, `StaffRefPort`), `account`, `session` qua `api`; controller web ghép tên nhân viên bằng `shared/port/StaffRefPort` để `rbac` không phụ thuộc `staffbroker`. Mọi thay đổi trên response cũ chỉ **thêm trường**.

**Tech Stack:** Java 21, Spring Boot 4.1, JdbcClient, Flyway, JUnit 5 + Mockito (`SecurityChainTest`, `@WebMvcTest`), Testcontainers PG16 (`*IntegrationTest`).

**Spec:** `docs/superpowers/specs/2026-11-28-staff-admin-api-design.md`

Viết tắt đường dẫn: `J` = `src/main/java/vn/hsr/ticket/identity`, `T` = `src/test/java/vn/hsr/ticket/identity`, `M` = `src/main/resources/db/migration/identity`.

## Global Constraints

- Gói `vn.hsr.ticket.identity.<module>.<layer>`; lớp `application` không import Spring/JDBC; bean ghép ở `IdentityBeans` (hoặc `IdentitySecurityConfig` cho guard).
- Lỗi: `DomainException(IdentityError.X)`; mã mới duy nhất `IN_USE("IDN-4093", 409, "Dữ liệu đang được sử dụng")`.
- Mọi ghi + sự kiện trong `UnitOfWorkPort`, sự kiện qua `OutboxPort`; payload không chứa tên/SĐT/email/`reason`.
- Test tên tiếng Việt không dấu snake_case. Mỗi task chạy `mvn test` (không cần Docker) xanh trước khi commit; task có migration chạy thêm `mvn verify`.
- Response có tên nhân viên đã giải mã: `Cache-Control: no-store`.
- Endpoint cũ chỉ thêm trường; record cũ thêm trường thì giữ constructor cũ (overload) để test hiện có biên dịch.
- Thao tác ghi: `guard.requireRecentAny` (step-up, `IDN-4034`); đọc: `guard.requireAny`.
- Thứ tự kiểm ở `/admin/users/{id}/**`: quyền → step-up → realm (`IDN-4041`).
- Vai trò/mã quyền thuộc application `identity`: chỉ đọc qua API (`IDN-4031`).
- `ArchitectureTest`, `ModulithTest` xanh (không vòng `rbac` → `staffbroker`, `account` không phụ thuộc `rbac`).
- Commit trên nhánh `feature/staff-admin-api`, kết thúc message bằng dòng `Co-Authored-By: Claude Opus 5.5 <noreply@anthropic.com>`.

## Review Focus

1. Tài khoản khách (realm `ticket-customer`) gọi mọi `/admin/users/{id}/**` → 404, kể cả `disable`/`enable` cũ (Task 2 có test cho từng endpoint).
2. Gán lại vai trò đã có (ACTIVE) với lý do rỗng → `grant_reason` thành `null`, không giữ lý do cũ (Task 4 test `gan_lai_khong_ly_do_xoa_ly_do_cu`).
3. Hai admin cùng sửa một vai trò → người sau nhận `IDN-4092`, không ghi đè im lặng (Task 12 test `sua_vai_tro_version_cu_bi_tu_choi`).
4. Admin tự thu hồi `SYSTEM_ADMIN` của mình khi là người duy nhất → `IDN-4093` (Task 13 test `thu_hoi_nguoi_quan_tri_cuoi_cung_bi_chan`).
5. Policy staff đã bị đổi trên môi trường (version > 1) → migration Task 3 không đè (integration test `policy_da_doi_khong_bi_ghi_de`).

---

### Task 0: Nhánh và spec

- [ ] **Step 1:** `git checkout -b feature/staff-admin-api`
- [ ] **Step 2:** Commit spec: `git add docs/superpowers/specs/2026-11-28-staff-admin-api-design.md docs/superpowers/plans/2026-11-28-staff-admin-api.md && git commit -m "docs(spec): API quản trị nhân viên, vai trò, mã quyền"`

---

### Task 1: `IDN-4093` và `StaffRefPort`

**Files:**
- Modify: `J/shared/kernel/IdentityError.java` (thêm `IN_USE` sau `VERSION_CONFLICT`)
- Create: `J/shared/port/StaffRefPort.java`
- Create: `J/staffbroker/infrastructure/persistence/JdbcStaffRefAdapter.java`
- Modify: `J/IdentityBeans.java` (bean `StaffRefPort`)
- Modify: `T/support/Fakes.java` (thêm `MemoryStaffRefs`)
- Test: `T/staffbroker/infrastructure/StaffRefAdapterIntegrationTest.java` (Testcontainers, theo mẫu integration test sẵn có)

**Interfaces:**
- Produces:
  ```java
  public interface StaffRefPort {
      Map<UUID, StaffRef> refs(Collection<UUID> userIds);   // id không có staff_profile thì vắng; input rỗng → Map.of() không truy vấn
      default StaffRef ref(UUID userId) { return userId == null ? null : refs(List.of(userId)).get(userId); }
      record StaffRef(UUID userId, String employeeCode, String displayName) { /* toString không in displayName */ }
  }
  ```
  `Fakes.MemoryStaffRefs implements StaffRefPort` với `put(UUID, String code, String name)`.

- [ ] **Step 1: Test** `tra_theo_lo_bo_qua_id_khong_co_ho_so`: seed 2 `staff_profile` (qua `JdbcStaffProfileRepository.upsert` + cipher thật của test), gọi `refs([a, b, random])` → map 2 khoá, `displayName` đã giải mã; `refs(List.of())` → rỗng. `toString` không chứa tên.
- [ ] **Step 2:** `mvn verify -Dit.test=StaffRefAdapterIntegrationTest` → FAIL (chưa có lớp).
- [ ] **Step 3:** Cài adapter: `SELECT user_id, employee_code, display_name_enc, enc_key_version FROM identity.staff_profile WHERE user_id = ANY(:ids)` (truyền `UUID[]`), giải mã bằng `PiiCipherPort`. Bean trong `IdentityBeans`.
- [ ] **Step 4:** chạy lại → PASS; `mvn test -Dtest=ArchitectureTest,ModulithTest` → PASS.
- [ ] **Step 5:** Commit `feat(shared): StaffRefPort tra mã và tên nhân viên theo lô, mã lỗi IDN-4093`.

---

### Task 2: Kiểm realm nhân viên cho `/admin/users/{id}/**`

**Files:**
- Modify: `J/shared/infrastructure/security/AdminPermissionGuard.java`, `J/shared/infrastructure/security/IdentitySecurityConfig.java` (bean nhận thêm `AccountApi`, `TenantApi`)
- Modify: `J/account/infrastructure/web/AdminAccountController.java` (disable, enable)
- Modify: `J/rbac/infrastructure/web/AdminRbacController.java` (assign, revoke, simulate, recertify)
- Test: `T/security/SecurityChainTest.java`

**Interfaces:**
- Produces: `public void requireStaffTarget(UUID userId)` trong `AdminPermissionGuard`: `accounts.findById(userId)` rỗng, `status = DELETED`, hoặc `tenantId != tenants.requireByCode(staffTenant).id()` → `DomainException(NOT_FOUND)`. Gọi **sau** `require*`.
- Constructor mới: `AdminPermissionGuard(RbacApi rbac, PolicyApi policies, AccountApi accounts, TenantApi tenants, String staffTenant, Clock clock)`.

- [ ] **Step 1: Test** trong `SecurityChainTest`: thêm helper `staffTarget(UUID)` stub `accounts.findById` trả `new AccountView(id, 2, "ACTIVE")`; cập nhật các test admin hiện có đang dùng `target`/`uid` để gọi helper. Test mới:
  - `admin_users_id_tai_khoan_khach_tra_404`: stub `AccountView(id, 1, "ACTIVE")`, người gọi đủ quyền + token mới; `disable`, `enable`, `PUT roles`, `DELETE roles/X`, `simulate`, `recertify` đều `status 404`, `jsonPath("$.code")="IDN-4041"`; `verify(accounts, never()).disable(...)`, `verify(rbac, never()).assign(any())`.
  - `admin_users_id_khong_quyen_tra_403_truoc_khi_kiem_realm`: không quyền + id lạ → 403.
  - `admin_users_id_token_cu_tra_4034_truoc_khi_kiem_realm`: đủ quyền, token cũ, id khách → `IDN-4034`.
- [ ] **Step 2:** `mvn test -Dtest=SecurityChainTest` → test mới FAIL.
- [ ] **Step 3:** Cài `requireStaffTarget`, gọi trong 6 endpoint ngay sau dòng `guard.require*`.
- [ ] **Step 4:** `mvn test` → PASS.
- [ ] **Step 5:** Commit `fix(admin): endpoint /admin/users/{id} chỉ nhận tài khoản realm nhân viên`.

---

### Task 3: Migration schema và seed

**Files:**
- Create: `M/V202611281000__identity_staff_admin_catalog.sql`
- Test: `T/rbac/infrastructure/StaffAdminCatalogMigrationIntegrationTest.java`

Nội dung migration (một file):
1. `ALTER TABLE identity.user_role ADD COLUMN grant_reason varchar(500);`
2. `ALTER TABLE identity.role ADD COLUMN status varchar(16) NOT NULL DEFAULT 'ACTIVE', ADD COLUMN updated_by_user_id uuid;` + `ck_role_status CHECK (status IN ('ACTIVE','ARCHIVED'))`.
3. `ALTER TABLE identity.permission ADD COLUMN created_at timestamptz NOT NULL DEFAULT now(), ADD COLUMN updated_at timestamptz NOT NULL DEFAULT now();`
4. Permission `identity.role.manage` ("Tạo, sửa vai trò và danh mục mã quyền", `application_id` của `identity`), gắn `SYSTEM_ADMIN` của `ticket-staff` (mẫu `V202611021100`, thêm `application_id` như `V202611251000`); `ON CONFLICT DO NOTHING`.
5. Policy `ticket-staff`: chỉ khi tồn tại đúng một dòng `tenant_policy` của tenant và nó là `version = 1`, `ACTIVE`: chèn `version 2` với `replace(policy_yaml, 'fourEyesApproval: true', 'fourEyesApproval: false')` (và `version: 1` → `version: 2`), `base_version 1`, `effective_from now()`; chuyển bản 1 `ARCHIVED` **trước** khi chèn (chỉ mục `uq_tenant_policy_tenant_id_active`). Dùng một khối `DO $$ ... $$`.

- [ ] **Step 1: Test** (Testcontainers, toàn bộ migration trên DB sạch):
  - `migration_tao_cot_va_quyen_role_manage`: cột `user_role.grant_reason`, `role.status` mặc định `ACTIVE` cho mọi vai trò seed; `SYSTEM_ADMIN` có `identity.role.manage`, `USER_ADMIN` không có.
  - `policy_staff_tat_duyet_cheo`: bản ACTIVE của `ticket-staff` là version 2, YAML chứa `fourEyesApproval: false`; version 1 `ARCHIVED`; `ticket-customer` không đổi.
  - `policy_da_doi_khong_bi_ghi_de`: dựng DB tới migration trước (Flyway `target`), chèn thêm version 2 ACTIVE thủ công, chạy tiếp → bản ACTIVE vẫn là bản thủ công, không có version 3.
- [ ] **Step 2:** `mvn verify -Dit.test=StaffAdminCatalogMigrationIntegrationTest` → FAIL.
- [ ] **Step 3:** Viết migration.
- [ ] **Step 4:** `mvn verify` → PASS (gồm `ApplicationMigrationIntegrationTest` hiện có).
- [ ] **Step 5:** Commit `feat(db): grant_reason, role.status, quyền identity.role.manage, tắt duyệt chéo policy seed`.

---

### Task 4: Lý do khi gán vai trò

**Files:**
- Modify: `J/rbac/api/AssignRoleCommand.java`, `J/rbac/domain/UserRole.java`, `J/rbac/domain/RoleAssignmentRequest.java`, `J/rbac/application/RbacService.java`, `J/rbac/infrastructure/persistence/JdbcRbacRepository.java`, `J/rbac/infrastructure/web/AdminRbacController.java`, `T/support/Fakes.java` (nếu cần)
- Test: `T/rbac/RbacServiceTest.java`, `T/security/SecurityChainTest.java`

**Interfaces:**
- `AssignRoleCommand(String tenantCode, UUID userId, String roleCode, Map<String,Object> scope, UUID requestedBy, String reason)` + constructor cũ 5 tham số (`reason = null`).
- `UserRole`: thêm trường `String grantReason` (constructor mới 9 tham số, giữ constructor 8 tham số với `null`), getter `grantReason()`.
- `RoleAssignmentRequest`: thêm `String reason` (constructor 7 tham số, giữ 6 tham số), getter `reason()`.
- `AssignBody(@NotBlank String roleCode, Map<String,Object> scope, @Size(max = 500) String reason)`.
- Chuẩn hoá ở `RbacService.assign`: `trim`, rỗng → `null`, > 500 → `VALIDATION_FAILED`.

- [ ] **Step 1: Test** (`RbacServiceTest`):
  - `gan_vai_tro_thuong_luu_ly_do`: `grantReason() == "Phụ trách SMS"` (đầu vào `"  Phụ trách SMS "`).
  - `gan_vai_tro_nhay_cam_luu_ly_do_vao_yeu_cau_va_khi_duyet`: request `reason()` có giá trị; sau `approve` thì `UserRole.grantReason()` bằng đó (cả nhánh `PENDING_MFA`).
  - `gan_lai_khong_ly_do_xoa_ly_do_cu`: gán có lý do rồi gán lại `reason = null` → `grantReason() == null`.
  - `dong_bo_group_ghi_ly_do_null`.
  - `ly_do_qua_500_ky_tu_bi_tu_choi` → `IDN-4222`.
  - `SecurityChainTest` `admin_gan_vai_tro_truyen_ly_do`: body `{"roleCode":"X","reason":"abc"}` → `verify(rbac).assign(argThat(c -> "abc".equals(c.reason())))`.
  - Payload `RoleAssignedPayload` không có `reason` (giữ nguyên).
- [ ] **Step 2:** `mvn test -Dtest=RbacServiceTest,SecurityChainTest` → FAIL.
- [ ] **Step 3:** Cài; `JdbcRbacRepository` ghi/đọc `user_role.grant_reason`, `role_assignment_request.reason`.
- [ ] **Step 4:** `mvn test` → PASS.
- [ ] **Step 5:** Commit `feat(rbac): ghi lý do gán vai trò (grant_reason)`.

---

### Task 5: Cờ `roles.fourEyesApproval`

**Files:**
- Modify: `J/policy/api/TenantPolicy.java` (`Roles(Duration mfaSetupDeadline, boolean fourEyesApproval)`, mặc định `true` trong `defaults`), `J/policy/infrastructure/yaml/YamlPolicyParser.java` (`bool(roles, "fourEyesApproval", "roles.fourEyesApproval", base.roles().fourEyesApproval())`)
- Modify: `J/rbac/application/RbacService.java` (constructor thêm `PolicyApi policies` sau `tenants`), `J/IdentityBeans.java`, `T/support/Wiring.java`
- Sửa mọi chỗ `new TenantPolicy.Roles(x)` (grep) thành 2 tham số.
- Test: `T/policy/YamlPolicyParserTest.java` (hoặc test parser hiện có), `T/rbac/RbacServiceTest.java`

**Interfaces:**
- `RbacService(RoleRepository, RbacRepository, ApplicationRepository, TenantApi, PolicyApi, SessionApi, AccountApi, OutboxPort, UnitOfWorkPort, Clock)`.
- `assign` với vai trò nhạy cảm khi `policies.forTenantCode(tenantCode).roles().fourEyesApproval() == false`: không tạo request; có phiên MFA → `activate(...)` với `grantedBy = requestedBy`; chưa có → `UserRole` `PENDING_MFA` như nhánh `approve`. Trả `AssignmentOutcome(active, null)`.

- [ ] **Step 1: Test:**
  - Parser: `four_eyes_mac_dinh_true` (YAML không có trường), `four_eyes_false_doc_duoc`, `four_eyes_sai_kieu_bao_loi` (`fourEyesApproval: "x"` → `PolicyFormatException`).
  - `RbacServiceTest` (policy staff trong `Wiring.policyRepository` có `fourEyesApproval: false`):
    - `tat_duyet_cheo_vai_tro_nhay_cam_co_hieu_luc_ngay`: người nhận có phiên `amr` chứa `mfa` → `ACTIVE`, `grantedBy == requestedBy`, `requests` rỗng, outbox có `ROLE_ASSIGNED`, `outcome.active() == true`.
    - `tat_duyet_cheo_chua_mfa_vao_pending_mfa`: không phiên MFA → `PENDING_MFA`, không phát `ROLE_ASSIGNED`, `outcome.active() == false`, `pendingRequestId() == null`.
    - `bat_duyet_cheo_giu_hanh_vi_cu`: policy không khai trường → tạo request.
    - `yeu_cau_cu_van_duyet_duoc_khi_tat_co`.
- [ ] **Step 2:** chạy các test → FAIL.
- [ ] **Step 3:** Cài.
- [ ] **Step 4:** `mvn test` → PASS.
- [ ] **Step 5:** Commit `feat(rbac): bật/tắt duyệt chéo gán vai trò bằng policy roles.fourEyesApproval`.

---

### Task 6: Đọc mở rộng trong `rbac`: vai trò của người, lịch sử yêu cầu, tên vai trò

**Files:**
- Modify: `J/rbac/domain/Role.java` (thêm `nameVi`, `status`, `version`, `updatedAt`; giữ constructor 7 tham số: `nameVi = code`, `status = "ACTIVE"`, `version = 0`, `updatedAt = null`), `J/rbac/infrastructure/persistence/JdbcRoleRepository.java`
- Create: `J/rbac/domain/Permission.java` `record Permission(int id, String code, String application, String descriptionVi, Instant updatedAt)`, `J/rbac/domain/PermissionRepository.java`, `J/rbac/infrastructure/persistence/JdbcPermissionRepository.java`
- Modify: `J/rbac/domain/RbacRepository.java`, `J/rbac/infrastructure/persistence/JdbcRbacRepository.java`
- Modify: `J/rbac/api/RbacApi.java`, `RoleView.java`, `AssignmentRequestView.java`, `RecertificationDueView.java`; Create: `J/rbac/api/UserRoleView.java`, `J/rbac/api/RequestQuery.java`
- Modify: `J/rbac/application/RbacService.java`, `J/IdentityBeans.java`, `T/support/Fakes.java` (`MemoryPermissionRepository`, phương thức mới của `MemoryRbacRepository`), `T/support/Wiring.java`
- Test: `T/rbac/RbacServiceTest.java`, `T/rbac/infrastructure/JdbcRbacRepositoryIntegrationTest.java` (tạo mới nếu chưa có)

**Interfaces:**
- `PermissionRepository`: `List<Permission> findAll()`, `Optional<Permission> findByCode(String code)` (Task 11 thêm ghi).
- `RbacRepository` thêm: `List<UserRole> findNotRevokedByUser(UUID userId)`; `List<RoleAssignmentRequest> findRequests(int tenantId, RoleAssignmentRequest.Status status, UUID userId /*nullable*/, int limit /*<=0: không giới hạn*/)` — PENDING sắp `created_at` tăng, khác sắp `decided_at` giảm.
- `record UserRoleView(String roleCode, String nameVi, String application, boolean sensitive, String status, Map<String,Object> scope, String grantSource, String grantReason, UUID grantedByUserId, Instant grantedAt, Instant lastRecertifiedAt)`.
- `record RequestQuery(String status, UUID userId, Integer limit)`; kiểm ở service: `status` ∈ `PENDING|APPROVED|REJECTED|EXPIRED`, `limit` null → 100, ngoài `1..500` → `VALIDATION_FAILED`; `limit` bỏ qua khi `PENDING`.
- `RoleView` thêm cuối: `String nameVi, Map<String,String> permissionDescriptions` (constructor cũ 5 tham số giữ lại).
- `AssignmentRequestView` thêm cuối: `String status, String roleNameVi, boolean sensitive, String reason, UUID approverId, Instant decidedAt` (giữ constructor 7 tham số).
- `RecertificationDueView` thêm cuối: `Instant grantedAt, UUID grantedByUserId` (giữ constructor cũ).
- `RbacApi` thêm: `List<UserRoleView> rolesOf(UUID userId)` (khác `REVOKED`, sắp `application` rồi `roleCode`); `List<AssignmentRequestView> requests(String tenantCode, RequestQuery query)`. `pendingRequests` gọi lại `requests(..., PENDING, null, null)`. `listRoles` bỏ vai trò `ARCHIVED`, điền `nameVi` và `permissionDescriptions`.

- [ ] **Step 1: Test** (`RbacServiceTest`):
  - `roles_of_tra_moi_trang_thai_tru_revoked`: ACTIVE, PENDING_MFA, LOCKED có; REVOKED không; đúng `grantSource`, `grantReason`, `grantedByUserId`, thứ tự.
  - `lich_su_yeu_cau_theo_trang_thai_va_nguoi`: 2 APPROVED, 1 REJECTED, 1 EXPIRED, 1 PENDING; `requests(APPROVED, null, null)` → 2 dòng mới nhất trước; `userId` lọc; `limit=1` → 1 dòng; `PENDING` với `limit=1` vẫn trả đủ.
  - `lich_su_limit_ngoai_mien_bi_tu_choi` (0, 501) → `IDN-4222`; `status=ABC` → `IDN-4222`.
  - `ma_tran_vai_tro_co_ten_va_mo_ta_quyen`, `ma_tran_bo_vai_tro_luu_tru`.
  - Integration: `findRequests` và `findNotRevokedByUser` trên PG thật (thứ tự, limit).
- [ ] **Step 2:** chạy → FAIL.
- [ ] **Step 3:** Cài (JdbcRoleRepository đọc `name_vi`, `status`, `version`, `updated_at`).
- [ ] **Step 4:** `mvn test` + `mvn verify -Dit.test=JdbcRbacRepositoryIntegrationTest` → PASS.
- [ ] **Step 5:** Commit `feat(rbac): vai trò của người, lịch sử yêu cầu, tên vai trò và mô tả quyền`.

---

### Task 7: Controller `role-assignments`, `role-recertifications`, `role-matrix` mở rộng

**Files:**
- Modify: `J/rbac/infrastructure/web/AdminRbacController.java` (nhận thêm `StaffRefPort`)
- Create: `J/rbac/infrastructure/web/AssignmentRequestResponse.java`, `J/rbac/infrastructure/web/RecertificationResponse.java`
- Test: `T/security/SecurityChainTest.java` (`@MockitoBean StaffRefPort staffRefs`)

**Interfaces:**
- `record AssignmentRequestResponse(UUID id, UUID userId, String roleCode, Map<String,Object> scope, UUID requestedBy, Instant createdAt, String application, String status, String roleNameVi, boolean sensitive, String reason, StaffRef user, StaffRef requester, StaffRef approver, Instant decidedAt)`.
- `record RecertificationResponse(UUID userId, String roleCode, Map<String,Object> scope, Instant lastReviewedAt, Instant dueAt, String application, StaffRef user, String roleNameVi, Instant grantedAt, StaffRef grantedBy)` — `roleNameVi` lấy từ `rbac.listRoles` (gom một lần).
- `GET /role-assignments?status=&userId=&limit=` → `ResponseEntity<List<AssignmentRequestResponse>>` no-store. `PENDING`: quyền và lọc như cũ. Khác: `requireAny(GLOBAL_GRANT, APP_GRANT, GLOBAL_APPROVE, APP_APPROVE)`, lọc theo hợp `applications(GRANT)` ∪ `applications(APPROVE)`. Gom mọi UUID (user, requester, approver) rồi gọi `staffRefs.refs` **một lần**.
- `GET /role-recertifications` → `ResponseEntity<List<RecertificationResponse>>` no-store.

- [ ] **Step 1: Test:**
  - `hang_cho_tra_ten_nhan_vien_va_no_store`: `$[0].user.displayName`, `$[0].requester.employeeCode`, `$[0].requestedBy` (UUID cũ còn), `Cache-Control` chứa `no-store`; `verify(staffRefs, times(1)).refs(any())`.
  - `user_admin_xem_lich_su_khong_xem_hang_cho`: chỉ `identity.user.manage` → `?status=APPROVED` 200, `?status=PENDING` 403.
  - `lich_su_chi_tra_app_nguoi_goi_gan_hoac_duyet`.
  - `ra_soat_tra_ten_va_nguoi_cap`.
  - `ma_tran_tra_name_vi_va_mo_ta`: `$[0].nameVi`, `$[0].permissionDescriptions['ticket.booking.view']`.
  - Test cũ của `role-assignments`, `role-recertifications`, `role-matrix` vẫn xanh (trường cũ giữ tên, kiểu).
- [ ] **Step 2:** `mvn test -Dtest=SecurityChainTest` → FAIL.
- [ ] **Step 3:** Cài.
- [ ] **Step 4:** `mvn test` → PASS.
- [ ] **Step 5:** Commit `feat(admin): hàng chờ, lịch sử, rà soát kèm tên nhân viên; ma trận kèm tên vai trò`.

---

### Task 8: Chi tiết nhân viên `GET /admin/users/{id}`

**Files:**
- Modify: `J/account/api/AccountApi.java` + Create `J/account/api/AccountDetailView.java`; Modify `J/account/application/AccountService.java`
- Modify: `J/staffbroker/api/StaffDirectoryApi.java`, `J/staffbroker/application/StaffDirectoryService.java` (nhận thêm `StaffRefPort`), `J/staffbroker/domain/StaffProfileRepository.java` + `JdbcStaffProfileRepository` (`Optional<StaffProfile> findByUserId(UUID)`), fake tương ứng ở test
- Modify: `J/staffbroker/infrastructure/web/AdminStaffController.java`, `J/IdentityBeans.java`
- Test: `T/staffbroker/StaffDirectoryServiceTest.java` (file hiện có hoặc tạo), `T/security/SecurityChainTest.java`

**Interfaces:**
- `record AccountDetailView(UUID id, int tenantId, String status, String disabledReason, Instant lastLoginAt, Instant createdAt)`; `Optional<AccountDetailView> AccountApi.detail(UUID userId)`.
- `StaffDirectoryApi`: `StaffDetail detail(UUID userId)` (không có tài khoản → `NOT_FOUND`);
  `record StaffDetail(UUID userId, String employeeCode, String displayName, String departmentCode, String status, String disabledReason, Instant lastLoginAt, Instant createdAt, boolean ssoLinked, List<StaffRoleView> roles, List<AssignmentRequestView> pendingRequests)` (toString không in tên);
  `record StaffRoleView(String roleCode, String nameVi, String application, boolean sensitive, String status, Map<String,Object> scope, String grantSource, String grantReason, StaffRef grantedBy, Instant grantedAt, Instant lastRecertifiedAt)`.
  `pendingRequests` = `rbac.requests(staffTenant, new RequestQuery("PENDING", userId, null))`. `grantedBy` qua `StaffRefPort` một lần, `null` khi `SSO_GROUP`.
- Endpoint: `guard.require(jwt, USER_MANAGE)` → `guard.requireStaffTarget(id)` → `directory.detail(id)`, no-store.

- [ ] **Step 1: Test:**
  - `chi_tiet_day_du_truong`: hồ sơ, `disabledReason`, `lastLoginAt`, `ssoLinked`, 3 vai trò (ACTIVE, PENDING_MFA, LOCKED; REVOKED vắng), `grantedBy.displayName`, một yêu cầu PENDING.
  - `chi_tiet_khong_co_ho_so_tra_truong_null`: tài khoản staff không có `staff_profile` → `employeeCode == null`.
  - `chi_tiet_vai_tro_sso_group_khong_co_nguoi_cap`.
  - `SecurityChainTest`: `chi_tiet_can_user_manage` (chỉ `staff.view` → 403), `chi_tiet_no_store`, `chi_tiet_tai_khoan_khach_404`.
- [ ] **Step 2:** chạy → FAIL.
- [ ] **Step 3:** Cài.
- [ ] **Step 4:** `mvn test` → PASS.
- [ ] **Step 5:** Commit `feat(admin): GET /admin/users/{id} chi tiết nhân viên`.

---

### Task 9: Phiên của nhân viên

**Files:**
- Create: `J/session/infrastructure/web/AdminSessionsController.java` (`@RequestMapping("/api/v1/admin/users/{id}/sessions")`)
- Modify: `T/security/SecurityChainTest.java` (thêm controller vào `@WebMvcTest`)

**Interfaces:**
- `record StaffSessionResponse(UUID sessionId, String channel, List<String> authMethods, int authLevel, Instant createdAt, Instant authenticatedAt, Instant expiresAt, String deviceRef)`.
- `GET` (`USER_MANAGE`, realm, no-store) → `sessions.listActive(id)` map.
- `DELETE /{sid}` (`requireRecent USER_MANAGE`, realm): `sessions.findActive(sid)` có và `userId != id` → `NOT_FOUND`; có và đúng người → `revoke(sid, "ADMIN")`, 204; rỗng (đã thu hồi, hết hạn hoặc không tồn tại) → 204 (idempotent; không phân biệt được sid lạ với sid đã thu hồi mà không đọc DB, chấp nhận).
- `DELETE` (`requireRecent USER_MANAGE`, realm) → `sessions.revokeAll(id, "ADMIN")`, 204.

- [ ] **Step 1: Test:** `phien_nhan_vien_khong_tra_ip` (JSON không có khoá `ip`, `userAgent`), `thu_hoi_phien_cua_nguoi_khac_404`, `thu_hoi_phien_da_thu_hoi_204`, `thu_hoi_mot_phien_can_step_up` (`IDN-4034`), `thu_hoi_moi_phien_goi_revoke_all_ly_do_admin`, `phien_tai_khoan_khach_404`.
- [ ] **Step 2:** `mvn test -Dtest=SecurityChainTest` → FAIL.
- [ ] **Step 3:** Cài.
- [ ] **Step 4:** `mvn test` → PASS.
- [ ] **Step 5:** Commit `feat(admin): xem và thu hồi phiên của nhân viên`.

---

### Task 10: Lọc danh bạ

**Files:**
- Modify: `J/account/api/AccountApi.java` (`Set<UUID> idsByStatus(String tenantCode, String status)`), repository account + JDBC + fake
- Modify: `J/rbac/api/RbacApi.java` (`Set<UUID> activeHolders(String tenantCode, String roleCode /*nullable*/, String application /*nullable*/)`), `RbacRepository` + JDBC + fake
- Modify: `J/staffbroker/api/StaffDirectoryApi.java`, `StaffDirectoryService.java`, `StaffProfileRepository.java`, `JdbcStaffProfileRepository.java`, fake
- Modify: `J/staffbroker/infrastructure/web/AdminStaffController.java`
- Test: `T/staffbroker/StaffDirectoryServiceTest.java`, `T/staffbroker/infrastructure/JdbcStaffProfileRepositoryIntegrationTest.java`, `T/security/SecurityChainTest.java`

**Interfaces:**
- `record StaffFilter(String status, String roleCode, String app, Boolean ssoLinked)` trong `StaffDirectoryApi`; `StaffPage search(String q, StaffFilter filter, int page, int size)`; giữ `search(q, page, size)` = filter rỗng.
- `status` ∉ `PENDING|ACTIVE|LOCKED|DISABLED` → `VALIDATION_FAILED`.
- `StaffProfileRepository.search(String text, String code, Set<UUID> include /*null = không lọc*/, Set<UUID> exclude /*null*/, int offset, int limit)` và `count(text, code, include, exclude)`; giữ overload cũ.
- Giao tập: `status` → `idsByStatus`; `roleCode`/`app` → `activeHolders`; `ssoLinked=true` → include `listLinks(staffTenant, "AUTHENTIK")` userIds; `false` → exclude tập đó. Tập include rỗng → `StaffPage(List.of(), 0, page, size)` không truy vấn.
- Đồng thời bỏ N+1 cũ không bắt buộc (ngoài phạm vi).

- [ ] **Step 1: Test:** `loc_theo_trang_thai`, `loc_theo_vai_tro_active` (PENDING_MFA không tính), `loc_theo_app`, `loc_chua_sso`, `loc_ket_hop_va_q`, `loc_tap_rong_khong_truy_van`, `trang_thai_la_bi_tu_choi`; integration `search_include_exclude`; `SecurityChainTest` `danh_ba_nhan_tham_so_loc` (`verify(directory).search(eq("van"), eq(new StaffFilter("ACTIVE","X",null,false)), eq(0), eq(20))`).
- [ ] **Step 2:** chạy → FAIL.
- [ ] **Step 3:** Cài.
- [ ] **Step 4:** `mvn test` + integration → PASS.
- [ ] **Step 5:** Commit `feat(admin): lọc danh bạ theo trạng thái, vai trò, ứng dụng, SSO`.

---

### Task 11: Danh mục mã quyền `/admin/permissions`

**Files:**
- Create: `J/rbac/api/RoleCatalogApi.java`, `J/rbac/api/PermissionView.java`, `J/rbac/api/PermissionChangedPayload.java`, `J/rbac/application/RoleCatalogService.java`, `J/rbac/infrastructure/web/AdminRoleCatalogController.java`
- Modify: `J/rbac/domain/PermissionRepository.java` + JDBC + fake, `J/shared/kernel/Topics.java` (`PERMISSION_CHANGED = "identity.permission.changed.v1"`), `J/shared/infrastructure/security/AdminPermissionGuard.java` (`ROLE_MANAGE = "identity.role.manage"`), `J/IdentityBeans.java`, `T/support/Wiring.java` (`roleCatalog`)
- Test: `T/rbac/RoleCatalogServiceTest.java`, `T/security/SecurityChainTest.java` (`@MockitoBean RoleCatalogApi`)

**Interfaces:**
- `record PermissionView(String code, String application, String descriptionVi, int roleCount, boolean editable)`.
- `RoleCatalogApi`: `List<PermissionView> permissions(String tenantCode, String app /*nullable*/)`; `PermissionView createPermission(String code, String descriptionVi, UUID by)`; `PermissionView updatePermission(String code, String descriptionVi, UUID by)`; `void deletePermission(String code, UUID by)`.
- `PermissionRepository` thêm: `Permission insert(String code, int applicationId, String descriptionVi)`, `void updateDescription(String code, String descriptionVi)`, `void delete(String code)`, `Map<String,Integer> activeRoleCounts()` (số vai trò `ACTIVE` chứa mã, dùng cho `roleCount`), `boolean inAnyRole(String code)` (kể cả vai trò `ARCHIVED`, dùng khi xoá).
- `record PermissionChangedPayload(String permissionCode, String application, String change, UUID changedBy, Instant at)`; `change` ∈ `CREATED|UPDATED|DELETED`.
- Quy tắc: regex `^[a-z][a-z0-9-]*\.[a-z][a-z0-9_]*\.[a-z][a-z0-9_]*$`, độ dài ≤ 64; app = đoạn đầu phải có trong `ApplicationRepository` và ≠ `identity`; `descriptionVi` trim, 1..255; trùng → `IDENTIFIER_EXISTS`; mã `identity.*` sửa/xoá → `FORBIDDEN`; xoá khi còn trong vai trò bất kỳ → `IN_USE`; không có → `NOT_FOUND`.
- Controller: `GET /api/v1/admin/permissions?app=` (`requireAny(ROLE_MANAGE, GLOBAL_GRANT, APP_GRANT)`; không có `ROLE_MANAGE` thì lọc theo `appAccess.applications(caller, GRANT)`); `POST` 201, `PATCH /{code}` 200, `DELETE /{code}` 204 đều `requireRecent(ROLE_MANAGE)`. Body: `CreatePermissionBody(@NotBlank @Size(max=64) String code, @NotBlank @Size(max=255) String descriptionVi)`, `UpdatePermissionBody(@NotBlank @Size(max=255) String descriptionVi)`.

- [ ] **Step 1: Test** (`RoleCatalogServiceTest`): `them_ma_quyen_hop_le_phat_su_kien` (outbox `PERMISSION_CHANGED`, `change=CREATED`), `them_ma_sai_dinh_dang`, `them_ma_app_la`, `them_ma_identity_bi_chan` (`IDN-4222`), `them_ma_trung` (`IDN-4091`), `sua_mo_ta`, `sua_ma_identity_bi_chan` (`IDN-4031`), `xoa_ma_dang_dung` (`IDN-4093`), `xoa_ma_chua_dung`; `SecurityChainTest`: `user_admin_xem_duoc_khong_sua_duoc_ma_quyen` (GET 200, POST 403), `them_ma_quyen_can_step_up`, `danh_muc_ma_quyen_loc_theo_app_nguoi_goi`.
- [ ] **Step 2:** chạy → FAIL.
- [ ] **Step 3:** Cài.
- [ ] **Step 4:** `mvn test` → PASS.
- [ ] **Step 5:** Commit `feat(rbac): quản lý danh mục mã quyền qua API`.

---

### Task 12: Vai trò `/admin/roles`

**Files:**
- Modify: `J/rbac/api/RoleCatalogApi.java`, `J/rbac/application/RoleCatalogService.java`, `J/rbac/infrastructure/web/AdminRoleCatalogController.java`, `J/rbac/domain/RoleRepository.java` + `JdbcRoleRepository` + fake, `J/rbac/domain/RbacRepository.java` + JDBC + fake (đếm người giữ), `J/shared/kernel/Topics.java` (`ROLE_CHANGED = "identity.role.changed.v1"`), `J/rbac/application/RbacService.java` (`assign` vai trò `ARCHIVED` → `VALIDATION_FAILED`)
- Create: `J/rbac/api/RoleDetailView.java`, `J/rbac/api/RoleChangedPayload.java`, `J/rbac/api/RoleDraft.java`
- Test: `T/rbac/RoleCatalogServiceTest.java`, `T/security/SecurityChainTest.java`, `T/rbac/infrastructure/JdbcRoleRepositoryIntegrationTest.java`

**Interfaces:**
- `record RoleDraft(String nameVi, boolean sensitive, List<String> requiredScopeKeys, Set<String> permissions)`.
- `record RoleDetailView(String code, String nameVi, String application, boolean sensitive, List<String> requiredScopeKeys, Map<String,String> permissions /*code → descriptionVi*/, String status, int holderCount, boolean editable, long version, Instant updatedAt)`.
- `RoleCatalogApi` thêm: `List<RoleDetailView> roles(String tenantCode, String app, boolean includeArchived)`, `RoleDetailView role(String tenantCode, String code)`, `RoleDetailView createRole(String tenantCode, String code, String application, RoleDraft draft, UUID by)`, `RoleDetailView updateRole(String tenantCode, String code, RoleDraft draft, long expectedVersion, UUID by)`, `void archiveRole(String tenantCode, String code, UUID by)`.
- `RoleRepository` thêm: `Role insert(int tenantId, String code, String nameVi, int applicationId, boolean sensitive, List<String> keys, UUID by)`, `Optional<Role> lockByCode(int tenantId, String code)` (`FOR UPDATE`), `void update(int roleId, String nameVi, boolean sensitive, List<String> keys, long newVersion, UUID by)`, `void replacePermissions(int roleId, Set<Integer> permissionIds)`, `void archive(int roleId, UUID by)`, `boolean hasGroupMapping(int roleId)`.
- `RbacRepository` thêm: `Map<Integer,Integer> holderCounts(int tenantId)` (user_role khác REVOKED), `boolean hasPendingRequest(int roleId)`.
- `record RoleChangedPayload(String roleCode, String application, String change, List<String> permissionsAdded, List<String> permissionsRemoved, boolean sensitive, UUID changedBy, Instant at)` (danh sách sắp xếp).
- Quy tắc (spec 5.13): mã `^[A-Z][A-Z0-9_]{1,39}$`; `nameVi` trim 1..100; app ACTIVE và ≠ `identity`; mã quyền phải tồn tại và cùng app (`VALIDATION_FAILED`); khoá phạm vi `^[a-z][A-Za-z0-9]{0,39}$`, không chứa `applications`, không trùng; đổi tập khoá khi `holderCount > 0` → `IN_USE`; `version != expectedVersion` → `VERSION_CONFLICT`; vai trò `identity` → `FORBIDDEN`; `ARCHIVED` sửa → `VALIDATION_FAILED`; lưu trữ khi còn người giữ / yêu cầu PENDING / group mapping → `IN_USE`. Cập nhật trong một `UnitOfWork`, `lockByCode` trước.
- Controller: `GET /api/v1/admin/roles?app=&includeArchived=false`, `GET /roles/{code}` (quyền như `GET /permissions`, lọc app tương tự); `POST /roles` 201, `PUT /roles/{code}` 200, `POST /roles/{code}/archive` 204 (`requireRecent(ROLE_MANAGE)`). Body `CreateRoleBody(code, nameVi, application, sensitive, requiredScopeKeys, permissions)`, `UpdateRoleBody(nameVi, sensitive, requiredScopeKeys, permissions, @NotNull Long expectedVersion)`.

- [ ] **Step 1: Test** (`RoleCatalogServiceTest`): `tao_vai_tro_phat_su_kien_created`, `tao_vai_tro_quyen_khac_app_bi_tu_choi`, `tao_vai_tro_thuoc_identity_bi_chan`, `tao_vai_tro_khoa_applications_bi_chan`, `sua_vai_tro_doi_quyen_phat_added_removed`, `sua_vai_tro_version_cu_bi_tu_choi` (`IDN-4092`), `doi_khoa_pham_vi_khi_con_nguoi_giu_bi_chan` (`IDN-4093`), `sua_vai_tro_identity_bi_chan` (`IDN-4031`), `luu_tru_khi_con_nguoi_giu_bi_chan`, `luu_tru_khi_con_yeu_cau_cho_bi_chan`, `luu_tru_roi_khong_gan_duoc` (`RbacService.assign` → `IDN-4222`), `doi_quyen_co_hieu_luc_ngay_voi_nguoi_giu` (`rbac.permissionsOf(user)` có mã mới ngay sau `updateRole`); integration `replace_permissions_va_lock`; `SecurityChainTest`: `tao_vai_tro_can_role_manage` (USER_ADMIN → 403), `tao_vai_tro_can_step_up`, `sua_vai_tro_truyen_expected_version`.
- [ ] **Step 2:** chạy → FAIL.
- [ ] **Step 3:** Cài.
- [ ] **Step 4:** `mvn test` + integration → PASS.
- [ ] **Step 5:** Commit `feat(rbac): quản lý vai trò qua API (tạo, sửa, lưu trữ)`.

---

### Task 13: Không tự khoá hệ thống

**Files:**
- Modify: `J/rbac/api/RbacApi.java`, `J/rbac/application/RbacService.java`, `J/rbac/domain/RbacRepository.java` + JDBC + fake, `J/account/infrastructure/web/AdminAccountController.java`
- Test: `T/rbac/RbacServiceTest.java`, `T/security/SecurityChainTest.java`, `T/flow/InactiveAccountDisableTest.java` (khẳng định không đổi)

**Interfaces:**
- `RbacRepository.activeHoldersOfPermission(int tenantId, String permissionCode, boolean forUpdate)` → `List<UUID>` (user_role ACTIVE của vai trò ACTIVE chứa mã).
- `RbacApi.ensureNotLastManager(String tenantCode, UUID userId)`: người còn lại = holders − `userId`, lọc `accounts.findById(..).active()`; rỗng → `IN_USE` với thông điệp "Không thể gỡ quản trị viên cuối cùng".
- `RbacService.revoke`: nếu vai trò bị thu hồi chứa `identity.user.manage` và đang ACTIVE → trong cùng `UnitOfWork` gọi kiểm với `forUpdate = true` trước khi thu hồi.
- `AdminAccountController.disable`: sau `requireStaffTarget`, gọi `rbac.ensureNotLastManager(staffTenant, userId)` trước `accounts.disable` (account không phụ thuộc rbac; không cùng transaction, chấp nhận). Job vô hiệu không gọi.

- [ ] **Step 1: Test:** `thu_hoi_nguoi_quan_tri_cuoi_cung_bi_chan`, `thu_hoi_khi_con_quan_tri_khac_duoc`, `quan_tri_khac_bi_vo_hieu_khong_tinh`, `thu_hoi_vai_tro_khong_mang_user_manage_khong_kiem`; `SecurityChainTest` `vo_hieu_nguoi_quan_tri_cuoi_cung_tra_4093` (`doThrow(new DomainException(IN_USE)).when(rbac).ensureNotLastManager(...)` → 409 `IDN-4093`, `verify(accounts, never()).disable`); `InactiveAccountDisableTest` hiện có vẫn xanh.
- [ ] **Step 2:** chạy → FAIL.
- [ ] **Step 3:** Cài.
- [ ] **Step 4:** `mvn test` → PASS.
- [ ] **Step 5:** Commit `feat(rbac): chặn gỡ người cuối cùng có identity.user.manage`.

---

### Task 14: Tài liệu và kiểm tra toàn bộ

**Files:**
- Modify: `CLAUDE.md` (A.5: "Admin RBAC", "Danh bạ nhân viên", "Policy engine" thêm `roles.fourEyesApproval`, ghi vai trò/mã quyền tạo qua API; B.8.2 bảng endpoint mới; B.8.4 `IDN-4093`; B.9 hai topic mới)
- Modify: spec §5.14 ghi rõ kiểm "người cuối cùng" khi vô hiệu tài khoản chạy ở controller, không cùng transaction (khác bản nháp).

- [ ] **Step 1:** Cập nhật tài liệu.
- [ ] **Step 2:** `mvn verify` (cần Docker) → BUILD SUCCESS, gồm `ArchitectureTest`, `ModulithTest`, mọi `*IntegrationTest`.
- [ ] **Step 3:** Chạy service local, `curl -s localhost:8081/v3/api-docs | jq '.components.schemas | keys'` có `StaffDetail`, `StaffRoleView`, `StaffRef`, `AssignmentRequestResponse`, `StaffSessionResponse`, `RoleDetailView`, `PermissionView` (bỏ qua nếu springdoc không bật; ghi lại).
- [ ] **Step 4:** Commit `docs: cập nhật CLAUDE.md cho API quản trị nhân viên, vai trò, mã quyền`.
