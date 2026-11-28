# Design Doc: API quản trị nhân viên, vai trò và mã quyền cho màn console

Status: Draft (chờ duyệt)
Date: 2026-11-28
Repo: `vsp-identity-service` (chính). Bên dùng: `vsp-frontend` module `identity` của Platform Console (spec riêng, làm sau).
Liên quan: CLAUDE.md A.5 (dòng "Admin RBAC", "Danh bạ nhân viên", "Step-up USER_ADMIN"), B.8.2; `vsp-customer-service/docs/superpowers/specs/2026-11-27-customer-service-design.md` §10.4.

## 1. Mục đích và lý do

Platform Console sắp làm màn quản lý nhân viên. Màn này gồm danh bạ, chi tiết nhân viên, gán và thu hồi vai trò, hàng chờ duyệt bốn mắt, rà soát định kỳ, vô hiệu tài khoản. DB của identity đã có gần đủ dữ liệu (`role.name_vi`, `permission.description_vi`, `user_role` đầy đủ trạng thái, phạm vi, nguồn cấp, người cấp, `user_account.disabled_reason`, `last_login_at`, `role_assignment_request` có `reason`, `approver_user_id`, `decided_at`), nhưng API admin hiện tại không trả các dữ liệu đó ra:

- Chưa có API xem chi tiết một nhân viên. Danh bạ chỉ trả mã vai trò `ACTIVE`, không thấy vai trò chờ duyệt, chờ MFA, bị khoá, không thấy phạm vi.
- Hàng chờ duyệt và danh sách rà soát chỉ có `userId`, `requestedBy`, nên người duyệt không biết mình duyệt cho ai.
- Ma trận vai trò chỉ có mã vai trò và mã permission.
- `POST /admin/users/{id}/disable|enable` không kiểm realm nên vô hiệu được cả tài khoản khách (trái spec customer-service §10.4).

Ngoài ra, vai trò và mã quyền hiện chỉ tạo hoặc sửa được bằng migration. Người dùng muốn mỗi trang, mỗi nút của console có một mã quyền, và quản trị viên tự quyết ai có quyền gì **trên giao diện**. Duyệt chéo (maker-checker) là cách đúng lâu dài, nhưng giai đoạn này người gán thay đổi là áp dụng luôn.

Đợt này bổ sung các API đó để console làm được màn đầy đủ: danh bạ và chi tiết nhân viên, quản lý vai trò, quản lý danh mục mã quyền.

## 2. Goals, non-goals, anti-goals

**Goals**
1. `GET /api/v1/admin/users/{id}`: chi tiết nhân viên, gồm mọi vai trò chưa bị thu hồi và các yêu cầu đang chờ duyệt.
2. Hàng chờ duyệt và danh sách rà soát trả kèm mã và tên của nhân viên liên quan cùng tên vai trò.
3. `role-matrix` trả thêm tên vai trò và mô tả permission.
4. Mọi endpoint `/api/v1/admin/users/{id}/**` chỉ chạy với tài khoản realm nhân viên.
5. Lọc danh bạ theo trạng thái, vai trò, ứng dụng, đã hoặc chưa SSO.
6. Gán vai trò ghi được lý do, và xem được lịch sử yêu cầu gán (đã duyệt, đã từ chối, đã hết hạn).
7. Admin xem và thu hồi phiên đăng nhập của một nhân viên.
8. Quản lý danh mục mã quyền qua API: xem, thêm, sửa mô tả, xoá mã chưa dùng (5.12).
9. Quản lý vai trò qua API: xem, tạo, sửa (tên, tập mã quyền, nhạy cảm, khoá phạm vi), lưu trữ vai trò không còn ai giữ (5.13).
10. Duyệt chéo khi gán vai trò bật hoặc tắt được bằng policy `roles.fourEyesApproval`; giai đoạn này tắt (5.11).
11. Không tự khoá hệ thống: không gỡ được người cuối cùng còn `identity.user.manage` (5.14).

**Non-goals**
- Sửa hoặc xoá tài khoản tạo trước.
- Lịch sử thay đổi quyền đầy đủ theo người. Identity không có bảng audit; sự kiện `identity.role.*` đi sang BC-21. Lịch sử yêu cầu ở goal 6 chỉ gồm vai trò nhạy cảm (có `role_assignment_request`).
- Audit việc xem tên nhân viên.
- Lý do khi từ chối yêu cầu.
- Duyệt chéo cho việc sửa vai trò và mã quyền (người sửa áp dụng ngay; mọi thay đổi phát sự kiện để BC-21 lưu vết, làm duyệt sau).
- Giao quyền định nghĩa vai trò theo từng application (vd người quản lý notification tự tạo vai trò notification). Đợt này chỉ một quyền chung `identity.role.manage`.
- Sửa vai trò, mã quyền của application `identity` qua API.
- Quản lý danh sách application, map group SSO sang vai trò (`staff_group_role_mapping`) qua API.
- IP và user agent của phiên.
- Tìm khách hàng (thuộc customer-service).
- UI console (spec riêng của `vsp-frontend`).

**Anti-goals (làm thế này là hỏng dù "chạy được")**
- Endpoint admin nhân viên đọc hoặc sửa được tài khoản khách.
- Người chỉ có `identity.staff.view` (vai trò `APP_ACCESS_MANAGER`) xem được chi tiết nhân viên hoặc vai trò ở ứng dụng khác.
- Response chứa tên nhân viên đã giải mã mà không có `Cache-Control: no-store`.
- Đổi kiểu hoặc bỏ trường của response đang có. Mọi thay đổi trên endpoint cũ chỉ được **thêm trường**; client cũ (console hiện tại, test) không phải sửa.
- Tạo vòng phụ thuộc giữa module (Modulith, ArchUnit phải xanh).
- Truy vấn join chéo bảng của module khác (A.2, giống `StaffDirectoryService`).
- API sửa được vai trò hoặc mã quyền của application `identity` (`SYSTEM_ADMIN`, `USER_ADMIN`, `APP_ACCESS_MANAGER`, `identity.*`), hoặc tạo vai trò mới thuộc `identity`. Làm được thì người có `identity.role.manage` tự nâng quyền của mình hoặc khoá cả hệ thống.
- Thu hồi hoặc vô hiệu khiến không còn ai có `identity.user.manage`.
- Tắt duyệt chéo mà bỏ luôn yêu cầu MFA của vai trò nhạy cảm.

## 3. Ràng buộc

- Quy ước CLAUDE.md phần A: gói `<module>.<layer>`, lớp `application` không có Spring, bean ghép ở `IdentityBeans`, lỗi `DomainException(IdentityError.X)`, migration `V<yyyyMMddHHmm>__identity_<mô_tả>.sql`, test tiếng Việt không dấu snake_case, cập nhật A.5 và B.8.2 trong cùng commit, `mvn verify` xanh.
- Quyền kiểm bằng `AdminPermissionGuard` theo vai trò hiện hành trong DB. Thao tác ghi dùng `requireRecent*` (step-up, `IDN-4034`), thao tác đọc không cần step-up.
- Hằng số quyền: `identity.user.manage` (GLOBAL_GRANT), `identity.role.approve` (GLOBAL_APPROVE), `identity.app_access.grant` (APP_GRANT), `identity.app_access.approve` (APP_APPROVE), `identity.staff.view`. Vai trò `USER_ADMIN` chỉ có `identity.user.manage`, còn `SYSTEM_ADMIN` có cả `user.manage` lẫn `role.approve`.
- `staffbroker` đã phụ thuộc `rbac`, `account`, `federation` qua `api`. `rbac` **không được** phụ thuộc `staffbroker`.
- Quy mô realm nhân viên: vài nghìn tới tối đa khoảng 50 nghìn tài khoản.
- JSON camelCase, thời gian ISO-8601 UTC.

## 4. Approaches (đã chọn A)

| # | Cách | Đánh đổi | Quyết định |
|---|---|---|---|
| A | Thêm API chi tiết. Các danh sách (hàng chờ, rà soát, lịch sử) do identity tự ghép mã và tên nhân viên, tên vai trò | Console gọi một lần là đủ hiển thị; tên đã giải mã chỉ nằm trong response admin `no-store`; mỗi dòng tốn thêm truy vấn (gom theo lô nên ít) | **Chọn** (người dùng) |
| B | Thêm `GET /admin/users?ids=`, danh sách giữ nguyên id, console tự ghép | Ít sửa backend, dùng chung được; nhưng mỗi màn gọi hai lần, và người duyệt chỉ có `identity.role.approve` không tra được tên (phải nới quyền) | Loại |
| C | Gán thẳng từng mã quyền cho từng người (bảng mới `user_permission`) | Linh hoạt nhất; nhưng phạm vi, rà soát, đồng bộ group, token claim phải làm lại cho từng mã, và khó rà soát khi nhiều người nhiều mã | Loại (người dùng chọn quản lý vai trò qua giao diện) |
| D | Quản trị viên tạo, sửa vai trò bằng cách chọn mã quyền, rồi gán vai trò cho người | Giữ nguyên mô hình vai trò đang có; cần thêm API quản lý vai trò và mã quyền | **Chọn** |

Quản trị qua giao diện (quyết định của người dùng): vai trò và mã quyền quản lý qua API, không qua migration (migration chỉ dùng cho schema và seed ban đầu). Người dùng gán **vai trò** cho nhân viên; muốn cấp riêng một nút thì tạo vai trò chỉ chứa mã đó. Không gán thẳng mã quyền cho người: phạm vi, rà soát định kỳ, đồng bộ group và lịch sử cấp đều đang gắn với vai trò.

Ai thấy gì (quyết định của người dùng): xem chi tiết nhân viên cần `identity.user.manage`, và người có quyền này thấy **mọi** vai trò của nhân viên. Người chỉ có `identity.staff.view` vẫn tìm được trong danh bạ để cấp quyền (thấy cả cột `roles` như hiện tại), nhưng không mở được chi tiết. Ai được `staff.view` là việc quản trị viên quyết. *(Quyết định của Claude, theo nguyên tắc "mã quyền quyết định ai thấy gì" của người dùng: không tách thêm mã.)*

## 5. Thiết kế

### 5.1 Tra danh tính nhân viên theo lô: `StaffRefPort`

Hàng chờ và rà soát nằm ở `AdminRbacController` (module `rbac`), còn tên nhân viên nằm ở `staffbroker`. Để `rbac` không phụ thuộc `staffbroker`:

- Thêm `shared/port/StaffRefPort`: `Map<UUID, StaffRef> refs(Collection<UUID> userIds)`, với `record StaffRef(UUID userId, String employeeCode, String displayName)`. Id không có `staff_profile` thì vắng trong map, và response ghi `null` (ví dụ tài khoản hệ thống).
- `staffbroker` cài port (adapter trong `staffbroker/infrastructure`, một truy vấn `WHERE user_id = ANY(?)` trên `staff_profile` rồi giải mã tên). Bean khai báo ở `IdentityBeans`.
- Controller (lớp web) dùng port này để ghép; `RbacService` không biết tên nhân viên.
- `toString` của `StaffRef` không in tên (theo mẫu `StaffSummary`).

*(Quyết định của Claude: port ở `shared/port`, đúng chỗ A.2 dành cho cổng dùng chung; đặt ở `staffbroker.api` sẽ tạo vòng `rbac` → `staffbroker` → `rbac`.)*

JSON của `StaffRef`: `{ "userId": "...", "employeeCode": "NV001", "displayName": "Nguyễn Văn A" }`.

### 5.2 Kiểm realm nhân viên cho `/api/v1/admin/users/{id}/**`

- Thêm `AdminPermissionGuard.requireStaffTarget(UUID userId)` (hoặc tên tương đương): tài khoản không tồn tại, đã `DELETED`, hoặc tenant không phải `identity.staff-tenant` thì ném `DomainException(IdentityError.NOT_FOUND)` (`IDN-4041`).
- Thứ tự kiểm: quyền → step-up (nếu là thao tác ghi) → realm. Người không có quyền nhận 403 trước nên không dò được id nào tồn tại; người có quyền mà token cũ luôn nhận `IDN-4034` trước, giống các endpoint hiện có. *(Quyết định của Claude.)*
- Áp cho: `GET /users/{id}` (mới), `POST /users/{id}/disable`, `/enable`, `PUT /users/{id}/roles`, `DELETE /users/{id}/roles/{roleCode}`, `POST /users/{id}/simulate`, `POST /users/{id}/roles/{roleCode}/recertify`, các endpoint phiên mới (5.8).
- Cần `AccountApi` trả tenant (`AccountView.tenantId` đã có) và so với id của tenant nhân viên; cách lấy id tenant là việc của builder.

### 5.3 `GET /api/v1/admin/users/{id}` (mới)

- Quyền: `identity.user.manage` (`guard.require`), không step-up. Kiểm realm (5.2). `Cache-Control: no-store`.
- Cài đặt: `StaffDirectoryApi.detail(UUID userId)` trong `StaffDirectoryService` ghép từ `staff_profile` và `api` của `account`, `rbac`, `federation`; tên người cấp và người yêu cầu ghép qua `StaffRefPort` (hoặc trực tiếp từ repository của chính `staffbroker`, tuỳ builder). Tài khoản realm nhân viên mà không có `staff_profile` (dữ liệu cũ, hiếm): trả hồ sơ với `employeeCode`, `displayName`, `departmentCode` là `null`.
- Response:

```json
{
  "userId": "…",
  "employeeCode": "NV001",
  "displayName": "Nguyễn Văn A",
  "departmentCode": "IT",
  "status": "ACTIVE",
  "disabledReason": null,
  "lastLoginAt": "2026-11-27T02:10:00Z",
  "createdAt": "2026-10-01T03:00:00Z",
  "ssoLinked": true,
  "roles": [
    {
      "roleCode": "NOTIFICATION_ADMIN",
      "nameVi": "Quản trị Notification Hub",
      "application": "notification",
      "sensitive": true,
      "status": "ACTIVE",
      "scope": {},
      "grantSource": "ADMIN",
      "grantReason": "Phụ trách kênh SMS",
      "grantedBy": { "userId": "…", "employeeCode": "NV002", "displayName": "Trần B" },
      "grantedAt": "2026-11-01T03:00:00Z",
      "lastRecertifiedAt": null
    }
  ],
  "pendingRequests": [ /* AssignmentRequest, 5.4 */ ]
}
```

- `grantedBy` là `user_role.granted_by_user_id` như code hiện ghi: vai trò thường là người gán, vai trò nhạy cảm là **người duyệt** (người yêu cầu xem ở lịch sử yêu cầu, 5.4). OpenAPI ghi rõ nghĩa này; console đặt nhãn "Người cấp/duyệt". *(Quyết định của Claude.)*
- `roles`: mọi dòng `user_role` có `status` khác `REVOKED` (`ACTIVE`, `PENDING_APPROVAL`, `PENDING_MFA`, `LOCKED`), sắp theo `application` rồi `roleCode`. `scope` là `user_role.scope` (object rỗng nếu null). `grantedBy` `null` khi `grantSource = SSO_GROUP` hoặc không tra được.
- `lastLoginAt` chỉ chính xác tới khoảng 1 giờ (cột chỉ cập nhật khi cũ hơn 1 giờ); OpenAPI ghi chú điều này.
- `pendingRequests`: yêu cầu `PENDING` của người này, mọi application (người xem có `user.manage` nên thấy hết).
- Cần thêm vào `api`: `AccountApi` trả `disabledReason`, `lastLoginAt`, `createdAt` (record mới, ví dụ `AccountDetailView`, không đổi `AccountView`); `RbacApi.rolesOf(UUID userId)` trả danh sách vai trò chưa thu hồi kèm `nameVi`, `application`, `sensitive`, `status`, `scope`, `grantSource`, `grantReason`, `grantedByUserId`, `grantedAt`, `lastRecertifiedAt`; `RbacApi` trả yêu cầu theo người (5.4).

### 5.4 Yêu cầu gán vai trò: `GET /api/v1/admin/role-assignments` (mở rộng)

Query param:
- `status`: `PENDING` (mặc định), `APPROVED`, `REJECTED`, `EXPIRED`. Giá trị khác: `IDN-4222` (như hiện tại).
- `userId` (tuỳ chọn): chỉ yêu cầu của một nhân viên.
- `limit` (tuỳ chọn, mặc định 100, tối đa 500; ngoài miền `IDN-4222`). **Chỉ áp cho trạng thái khác `PENDING`**: hàng chờ `PENDING` vẫn trả đủ, không cắt, để người duyệt không mất dòng mà không biết. `userId` dùng được với mọi trạng thái, kể cả `PENDING`. *(Quyết định của Claude.)*

Quyền và lọc:
- `status=PENDING`: **giữ nguyên** quy tắc hiện tại (cần `role.approve` hoặc `app_access.approve`, chỉ dòng của application người gọi duyệt được). Đây là hàng chờ của người duyệt.
- Trạng thái khác (lịch sử): cần một trong bốn quyền `user.manage`, `app_access.grant`, `role.approve`, `app_access.approve`; chỉ dòng của application người gọi **gán hoặc duyệt** được (`AppAccessApi.applications(caller, GRANT)` hợp `APPROVE`). Lý do: `USER_ADMIN` chỉ có `user.manage`, vẫn cần xem yêu cầu mình gửi được duyệt hay bị từ chối. *(Quyết định của Claude.)*

Sắp xếp: `PENDING` cũ nhất trước (như hiện tại); trạng thái khác `decided_at` mới nhất trước. Response vẫn là **mảng** (không phân trang, không đổi kiểu). `Cache-Control: no-store`.

Mỗi phần tử: giữ mọi trường cũ của `AssignmentRequestView` (`id`, `userId`, `roleCode`, `scope`, `requestedBy`, `createdAt`, `application`) và **thêm**:

| Trường | Nội dung |
|---|---|
| `status` | `PENDING`/`APPROVED`/`REJECTED`/`EXPIRED` |
| `roleNameVi`, `sensitive` | Từ `role` |
| `reason` | `role_assignment_request.reason` (lý do người gán nhập, 5.6) |
| `user`, `requester`, `approver` | `StaffRef` (5.1); `approver` `null` khi chưa quyết hoặc hết hạn |
| `decidedAt` | `null` khi `PENDING` |

Ghi chú: `requestedBy` (UUID) giữ nguyên tên trường; `StaffRef` của người yêu cầu đặt ở trường mới `requester` để không đổi kiểu trường cũ.

### 5.5 Rà soát: `GET /api/v1/admin/role-recertifications` (mở rộng)

Giữ quyền, lọc, giới hạn 500 như hiện tại. Thêm vào mỗi phần tử: `user` (`StaffRef`), `roleNameVi`, `grantedAt`, `grantedBy` (`StaffRef` hoặc `null`). `Cache-Control: no-store`.

### 5.6 Lý do khi gán vai trò

- `PUT /api/v1/admin/users/{id}/roles` nhận thêm `reason` tuỳ chọn (tối đa 500 ký tự, cắt khoảng trắng, rỗng thì coi như không có; quá dài `IDN-4222`). `AssignRoleCommand` thêm trường `reason` (giữ constructor cũ nếu test đang dùng).
- Vai trò nhạy cảm: ghi vào `role_assignment_request.reason` (cột đã có).
- Mọi vai trò: ghi vào cột mới `user_role.grant_reason varchar(500)` (migration mới). Khi yêu cầu được duyệt, `grant_reason` của `user_role` lấy từ `reason` của yêu cầu. Gán lại cùng vai trò thì ghi đè bằng lý do của lần gán mới, kể cả khi lần mới không có lý do (thành `null`), để `grant_reason` luôn khớp lần cấp hiện hành. Đồng bộ group SSO ghi `null`. *(Quyết định của Claude.)* Hiện chưa có chỗ nào ghi `role_assignment_request.reason`, nên không có dữ liệu cũ cần chuyển.
- Không đưa `reason` vào payload sự kiện (văn bản tự do có thể chứa PII; A.3).

### 5.7 `GET /api/v1/admin/role-matrix` (mở rộng)

`RoleView` thêm `nameVi` và `permissionDescriptions` (`{ "<permissionCode>": "<description_vi hoặc null>" }`, cùng tập khoá với `permissions`). Giữ `permissions` (mảng mã) như cũ. Quyền và lọc không đổi.

### 5.8 Phiên của nhân viên (mới)

| Endpoint | Quyền | Hành vi |
|---|---|---|
| `GET /api/v1/admin/users/{id}/sessions` | `identity.user.manage`, không step-up | Kiểm realm. Mảng phiên còn hiệu lực (`SessionApi.listActive`), mới nhất trước: `sessionId`, `channel`, `authMethods`, `authLevel`, `createdAt`, `authenticatedAt`, `expiresAt`, `deviceRef` (metadata client tự khai). Không trả IP, user agent. `Cache-Control: no-store` |
| `DELETE /api/v1/admin/users/{id}/sessions/{sid}` | `identity.user.manage`, step-up | Kiểm realm. `sid` không thuộc người này (hoặc không tồn tại) thì `IDN-4041`. `SessionApi.revoke(sid, "ADMIN")`; đã thu hồi rồi vẫn 204 (idempotent). 204 |
| `DELETE /api/v1/admin/users/{id}/sessions` | `identity.user.manage`, step-up | Kiểm realm. `SessionApi.revokeAll(userId, "ADMIN")` (gồm mốc `uid`), không vô hiệu tài khoản. 204 |

Lý do `ADMIN` đã nằm trong CHECK `ck_auth_session_revoke_reason`. Chưa ghi người thu hồi vào `identity.session.revoked.v1` (giới hạn đã biết, A.5 "API nội bộ khác").

### 5.9 Lọc danh bạ: `GET /api/v1/admin/users` (mở rộng)

Thêm query param tuỳ chọn, kết hợp bằng AND, và AND với `q`:

| Param | Ý nghĩa |
|---|---|
| `status` | `PENDING`, `ACTIVE`, `LOCKED`, `DISABLED` (giá trị khác `IDN-4222`) |
| `roleCode` | Có vai trò này ở trạng thái `ACTIVE` (cùng nghĩa với cột `roles` của danh sách) |
| `app` | Có ít nhất một vai trò `ACTIVE` thuộc application này |
| `ssoLinked` | `true`/`false` (`false` = tạo trước, chưa SSO lần nào) |

Quyền không đổi (`user.manage` hoặc `staff.view`). Response `StaffPage` không đổi.

Cài đặt (không join chéo module): mỗi module trả tập id của realm nhân viên qua `api`: `AccountApi` (id theo trạng thái), `RbacApi` (id có vai trò `ACTIVE` theo `roleCode` hoặc `app`), `FederationApi` (id đã liên kết provider `AUTHENTIK`). `StaffDirectoryService` giao các tập rồi truyền xuống `StaffProfileRepository.search/count` dưới dạng tập id được gồm (`user_id = ANY(?)`) hoặc loại trừ (`ssoLinked=false`: `NOT (user_id = ANY(?))`). Tập rỗng sau khi giao thì trả trang rỗng không cần truy vấn. Chấp nhận được với quy mô ở mục 3; nếu realm vượt khoảng 50 nghìn thì xem lại. *(Quyết định của Claude.)*

### 5.11 Duyệt chéo bật/tắt: `roles.fourEyesApproval`

- Policy engine đọc thêm `roles.fourEyesApproval` (boolean) vào `TenantPolicy.Roles`. Thiếu trường thì `true` (an toàn); sai kiểu thì dòng policy hỏng như các trường khác.
- `RbacService.assign` với vai trò nhạy cảm:
  - `true`: như hiện tại (tạo `role_assignment_request`, chờ người thứ hai).
  - `false`: không tạo yêu cầu, đi đúng đường của `approve` với người gán đóng vai người duyệt: có phiên MFA thì `ACTIVE`, chưa có thì `PENDING_MFA` (vẫn bị khoá sau `mfaSetupDeadline`). `granted_by_user_id` = người gán. `AssignmentOutcome.applied` phản ánh đúng.
- Yêu cầu `PENDING` có sẵn lúc tắt cờ vẫn duyệt, từ chối, hết hạn như cũ.
- Cờ chỉ áp cho gán vai trò. Sửa vai trò và mã quyền (5.12, 5.13) luôn áp dụng ngay ở đợt này.
- Giai đoạn này tắt: migration mới đặt `fourEyesApproval: false` cho `ticket-staff` **chỉ khi** bản ACTIVE vẫn là bản seed (version 1, chưa ai đổi), bằng cách thêm bản ACTIVE mới (bản cũ `ARCHIVED`). Môi trường đã đổi policy thì giữ nguyên, quản trị viên đề xuất policy mới (duyệt policy vẫn cần hai người, có chủ đích: đây là công tắc an ninh). *(Quyết định của Claude.)*

### 5.12 Danh mục mã quyền: `/api/v1/admin/permissions` (mới)

Mã quyền do đội dev đặt (code của trang hoặc nút phải kiểm đúng mã đó); quản trị viên đăng ký mã vào danh mục và gán qua vai trò. Mã chưa có code nào kiểm thì không có tác dụng.

| Endpoint | Quyền | Hành vi |
|---|---|---|
| `GET /permissions?app=` | `identity.role.manage`, `identity.user.manage` hoặc `identity.app_access.grant` | Mảng `{code, application, descriptionVi, roleCount, editable}`, sắp theo `code`. `roleCount` = số vai trò chưa lưu trữ chứa mã. `editable = false` với mã thuộc `identity`. Người không có `role.manage` chỉ thấy application mình gán được (như `role-matrix`) |
| `POST /permissions {code, descriptionVi}` | `identity.role.manage`, step-up | 201. Application lấy từ đoạn đầu của `code`, phải tồn tại và khác `identity` (`IDN-4222`). Sai định dạng `<app>.<resource>.<action>` `IDN-4222` (kiểm ở app, DB có CHECK và trigger). Trùng `IDN-4091`. `descriptionVi` bắt buộc, tối đa 255 |
| `PATCH /permissions/{code} {descriptionVi}` | như trên | 200. Mã `identity.*` `IDN-4031`. Không đổi được `code` (đổi mã = thêm mã mới, gỡ mã cũ) |
| `DELETE /permissions/{code}` | như trên | 204. Còn nằm trong vai trò nào (kể cả đã lưu trữ) thì `IDN-4093` (mới). Xoá thật (không có bảng nào khác trỏ tới) |

Phát `identity.permission.changed.v1` `{permissionCode, application, change: CREATED|UPDATED|DELETED, changedBy, at}` trong cùng transaction.

### 5.13 Vai trò: `/api/v1/admin/roles` (mới)

| Endpoint | Quyền | Hành vi |
|---|---|---|
| `GET /roles?app=&includeArchived=` | như `GET /permissions` | Mảng `{code, nameVi, application, sensitive, requiredScopeKeys, permissions[], status, holderCount, editable, version, updatedAt}`. `holderCount` = số `user_role` khác `REVOKED`. Mặc định bỏ vai trò `ARCHIVED` |
| `GET /roles/{code}` | như trên | Một vai trò, `permissions` kèm `descriptionVi` |
| `POST /roles {code, nameVi, application, sensitive, requiredScopeKeys, permissions[]}` | `identity.role.manage`, step-up | 201. `code` dạng `^[A-Z][A-Z0-9_]{1,39}$`, trùng `IDN-4091`. `application` phải ACTIVE và khác `identity`. Mọi mã quyền phải tồn tại và cùng application (`IDN-4222`). Danh sách quyền được rỗng (vai trò nháp) |
| `PUT /roles/{code} {nameVi, sensitive, requiredScopeKeys, permissions[], expectedVersion}` | như trên | 200, thay toàn bộ các trường đó. `version` khác `expectedVersion` `IDN-4092`. Không đổi `code`, `application`. Vai trò `identity` hoặc `ARCHIVED` `IDN-4031`/`IDN-4222` |
| `POST /roles/{code}/archive` | như trên | 204. Còn người giữ (khác `REVOKED`), còn yêu cầu `PENDING`, hoặc còn dòng `staff_group_role_mapping` thì `IDN-4093`. Không xoá thật vì `user_role` đã thu hồi và yêu cầu cũ còn trỏ tới |

Quy tắc:
- `requiredScopeKeys`: mỗi khoá dạng `^[a-z][A-Za-z0-9]{0,39}$`; khoá `applications` dành riêng cho `identity` (`IDN-4222`). Không đổi được tập khoá khi vai trò còn người giữ, vì người đang giữ không có phạm vi cho khoá mới (`IDN-4093`). *(Quyết định của Claude.)*
- Đổi `sensitive` từ `false` sang `true`: người đang giữ vẫn `ACTIVE` (không duyệt lại), job rà soát 180 ngày sẽ nhắc. Sang `false`: yêu cầu `PENDING` vẫn chờ duyệt như cũ.
- Thay đổi tập quyền có hiệu lực ngay trong identity (`AdminPermissionGuard`, `/me/authz`, `authz-context` đọc DB) và trong token sau lần làm mới kế tiếp (≤ 15 phút).
- Vai trò `ARCHIVED` không gán được (`IDN-4222`), không xuất hiện ở `role-matrix`, `applications`, lọc danh bạ.
- Phát `identity.role.changed.v1` `{roleCode, application, change: CREATED|UPDATED|ARCHIVED, permissionsAdded[], permissionsRemoved[], sensitive, changedBy, at}`.

Migration: `role.status varchar(16) NOT NULL DEFAULT 'ACTIVE'` (CHECK `ACTIVE`/`ARCHIVED`), `role.updated_by_user_id uuid`, `permission.created_at`, `permission.updated_at`; permission `identity.role.manage` (application `identity`) cấp cho `SYSTEM_ADMIN`. `role.version` đã có, mỗi lần sửa tăng 1.

Cài đặt: use case mới trong `rbac` (ví dụ `RoleCatalogService`, `RoleCatalogApi`), controller mới `AdminRoleCatalogController`; `RoleRepository` thêm ghi. Ghi role và `role_permission` trong một transaction, khoá dòng role `FOR UPDATE`.

*(Quyết định của Claude: một quyền chung `identity.role.manage` chỉ cho `SYSTEM_ADMIN`, vì định nghĩa vai trò mạnh hơn gán vai trò. `USER_ADMIN`, `APP_ACCESS_MANAGER` xem được danh mục để gán, không sửa được.)*

### 5.14 Không tự khoá hệ thống

- Thu hồi vai trò (`DELETE /users/{id}/roles/{roleCode}`) hoặc vô hiệu tài khoản (`disable`) mà sau đó realm nhân viên không còn tài khoản `ACTIVE` nào có vai trò `ACTIVE` mang `identity.user.manage` thì `IDN-4093`. Cài đặt: thu hồi kiểm trong transaction của thu hồi; vô hiệu kiểm ở `AdminPermissionGuard` trước khi gọi `account` (module `account` không phụ thuộc `rbac`), không cùng transaction. Không khoá dòng: hai admin thu hồi nhau đồng thời vẫn có thể lọt (cửa sổ rất hẹp).
- Job tự vô hiệu (`identity_disable_inactive`, reconcile) không áp quy tắc này (đã có trần số lượng; người đã nghỉ phải bị vô hiệu). *(Quyết định của Claude.)*

### 5.15 Tài liệu và OpenAPI

- Cập nhật CLAUDE.md: A.5 (dòng "Admin RBAC", "Danh bạ nhân viên", "Policy engine" cho `roles.fourEyesApproval`, ghi chú realm check), B.8.2 (bảng endpoint), B.8.4 (`IDN-4093` "Dữ liệu đang được sử dụng"), B.9 (`identity.role.changed.v1`, `identity.permission.changed.v1`) trong cùng commit. Ghi ở A.5 rằng vai trò và mã quyền mới tạo qua API, không seed bằng migration nữa (trừ application `identity`).
- Record response mới có tên ổn định để `openapi-typescript` sinh type dùng được ở `@vsp/api-identity` (ví dụ `StaffDetailResponse`, `StaffRoleView`, `StaffRef`, `AssignmentRequestResponse`, `StaffSessionResponse`). Tên cụ thể do builder chọn.

## 6. Kiểm thử

- Đơn vị và luồng (`Fakes`, `Wiring`): chi tiết đủ trường, vai trò mọi trạng thái trừ `REVOKED`; lọc danh bạ từng param và kết hợp; `grant_reason` khi gán thường, khi duyệt yêu cầu nhạy cảm, khi đồng bộ group; lịch sử yêu cầu theo trạng thái, `userId`, `limit`, thứ tự.
- `SecurityChainTest`: mỗi endpoint mới hoặc đổi quyền có ca thiếu quyền (403), thiếu step-up cho thao tác ghi (`IDN-4034`), tài khoản khách (404) cho mọi `/users/{id}/**` kể cả `disable`/`enable` hiện có; `no-store` trên response có tên; người chỉ có `staff.view` gọi chi tiết bị 403; `USER_ADMIN` (chỉ `user.manage`) xem được lịch sử nhưng không xem được hàng chờ `PENDING`.
- Integration (`*IntegrationTest`, Testcontainers): migration `grant_reason`; truy vấn `ANY` trên `staff_profile`.
- Danh mục: tạo/sửa/xoá mã quyền (định dạng, trùng, mã `identity.*`, mã đang dùng `IDN-4093`); tạo/sửa/lưu trữ vai trò (mã quyền khác application, `expectedVersion` cũ, đổi khoá phạm vi khi còn người giữ, lưu trữ khi còn người giữ hoặc group mapping, vai trò `identity` bị chặn); sự kiện `role.changed`/`permission.changed` đúng nội dung; quyền của người giữ đổi ngay theo vai trò (`AdminPermissionGuard`, `/me/authz`).
- Duyệt chéo: cờ tắt thì gán vai trò nhạy cảm vào `ACTIVE`/`PENDING_MFA` ngay, không tạo yêu cầu; cờ bật giữ hành vi cũ; policy thiếu trường coi là bật; migration chỉ đổi policy seed chưa ai sửa.
- Không tự khoá: thu hồi hoặc vô hiệu người cuối cùng có `user.manage` bị chặn; job vô hiệu không bị chặn.
- Test response cũ: các trường hiện có của `role-assignments`, `role-recertifications`, `role-matrix`, `users` giữ nguyên tên và kiểu.

## 7. Để lại cho builder

- Tên record, tên method trong `api`, cách tách lớp trong `application` và adapter.
- Cách lấy id tenant nhân viên để kiểm realm.
- Có gom `detail` qua `StaffRefPort` hay đọc thẳng repository của `staffbroker`.
- Thứ tự migration và tên file (theo quy ước).
- Có tách các use case danh mục thành lớp riêng hay gộp vào `RbacService`.
- Cách đếm `holderCount`, `roleCount` (một truy vấn gom, không N+1).
