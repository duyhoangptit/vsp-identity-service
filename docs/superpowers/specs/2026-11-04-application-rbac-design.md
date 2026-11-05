# Thiết kế: Phân quyền theo application (Identity Service) và áp dụng cho Notification Hub

- Ngày: 2026-11-04
- Phạm vi: `identity-service` (module `rbac`, `token`, migration), spec `notification-hub/specs/001-notification-hub`
- Trạng thái: chờ duyệt

## 1. Bối cảnh và lý do

VinSpeed gồm nhiều hệ thống con: Ticket Platform (bán vé), Notification Hub, File Storage, Identity Service và sẽ còn thêm. Identity Service xác thực và phân quyền tập trung cho tất cả.

Hiện trạng trong code:

- "Tenant" trong Identity là **realm** (`ticket-staff`, `ticket-customer`, sắp có `ticket-advertiser`), không phải tenant khách hàng. Role thuộc realm (`identity.role.tenant_id`).
- `identity.permission` là danh mục phẳng, không biết permission thuộc hệ thống nào. Tiền tố mã không thống nhất (`identity.user.manage` theo tên hệ thống, `booking.view` theo nghiệp vụ).
- Chỉ `USER_ADMIN` (`identity.user.manage`) gán được mọi role; không có cách giao quyền onboard cho người quản lý theo từng hệ thống.
- Notification Hub (mới có spec, chưa code) tự quản lý tài khoản vận hành ở `pnh_operators` (mật khẩu bcrypt, đúng một role trong `ADMIN`/`TEMPLATE_EDITOR`/`SUPPORT_VIEWER`).

Vấn đề người dùng nêu: muốn quản lý role/permission cho đội vận hành Notification Hub, và băn khoăn nên tổ chức theo portal, theo micro frontend hay cách khác.

**Quyết định (đã chốt với chủ dự án):** quản lý theo **application** (hệ thống con), không theo portal hay micro frontend. Portal và micro frontend chỉ là lớp hiển thị, chỉ đọc quyền để ẩn/hiện; quyền được thực thi ở API của từng application.

## 2. Mục tiêu, không phải mục tiêu, phản mục tiêu

**Mục tiêu**
1. Application là thực thể hạng nhất: mỗi permission và mỗi role thuộc đúng một application.
2. Mã permission thống nhất dạng `<app>.<resource>.<action>`, áp dụng cho cả permission hiện có (hệ thống chưa chạy production nên đổi được).
3. Có vai trò quản lý cấp cao chuyên onboard nhân viên vào các application, có thể giới hạn theo application.
4. Notification Hub dùng SSO nhân viên của Identity, bỏ tài khoản vận hành cục bộ, kiểm quyền bằng permission `notification.*`.
5. Portal/micro frontend lấy được danh sách quyền của người dùng cho một application để ẩn/hiện giao diện.

**Không phải mục tiêu (v1)**
- Không tạo mô hình phân quyền theo portal hay micro frontend.
- Không có API tự đăng ký application; application và permission khai báo bằng migration của identity-service.
- Không có role tổng hợp xuyên application (composite role). Một người cần quyền ở nhiều hệ thống thì được gán nhiều role.
- Không làm cho realm khách hàng hay advertiser; chỉ realm `ticket-staff`.
- Không làm vòng đời nhân viên (nhân sự tạo/sửa/khoá nhân viên trong Identity, Identity ghi sang authentik, gửi link kích hoạt, đổi job đối chiếu). Đã chốt hướng, làm ở tài liệu thiết kế thứ hai ngay sau tài liệu này. `USER_ADMIN` giữ nguyên quyền hiện tại cho tới khi tài liệu đó tách vai trò nhân sự.
- Không triển khai File Storage hay Ticket theo mô hình mới ngoài việc đổi mã permission của Ticket; chúng chỉ cần khai báo permission khi tích hợp.

**Phản mục tiêu (dù chạy được vẫn coi là hỏng)**
- Quyền chỉ được chặn ở frontend, API không kiểm.
- Một `APP_ACCESS_MANAGER` tự cấp quyền cho chính mình, hoặc cấp được role của application ngoài phạm vi được giao, hoặc tự nâng mình thành quản trị Identity.
- Bỏ qua duyệt bốn mắt, MFA, rà soát định kỳ hiện có khi gán role nhạy cảm.
- Notification Hub còn đường đăng nhập bằng mật khẩu cục bộ song song với SSO.

## 3. Mô hình dữ liệu (identity-service)

### 3.1 Bảng mới `identity.application`

| Cột | Kiểu | Ghi chú |
|---|---|---|
| `id` | int identity | PK |
| `app_code` | varchar(32) UNIQUE | `^[a-z][a-z0-9-]*$`, là đoạn đầu của mã permission. Vd `identity`, `ticket`, `notification` |
| `name_vi` | varchar(100) | |
| `status` | varchar(16) | `ACTIVE`/`DISABLED` |
| `created_at`, `updated_at`, `version` | | theo quy ước bảng hiện có |

Seed: `identity` (Identity Service), `ticket` (Ticket Platform), `notification` (Notification Hub), `file` (File Storage, chưa có permission).

Application `DISABLED`: không gán mới được role của nó và không hiện trong `/admin/applications`; role đang có, claim token và `/me/authz` không đổi (tắt application không làm khoá người dùng). *(quyết định của tôi)*

### 3.2 Thay đổi bảng hiện có

- `identity.permission`: thêm `application_id int NOT NULL` FK → `application`; CHECK mã khớp `^[a-z][a-z0-9-]*\.[a-z][a-z0-9_]*\.[a-z][a-z0-9_]*$` (đúng ba đoạn); ràng buộc đoạn đầu bằng `app_code` của application (kiểm bằng trigger hoặc trong migration seed, builder chọn).
- `identity.role`: thêm `application_id int NOT NULL` FK → `application`. Giữ `UNIQUE (tenant_id, role_code)`.
- Bất biến: mọi permission trong `role_permission` của một role phải cùng application với role (trigger hoặc kiểm ở lớp ghi; hiện role/permission chỉ ghi bằng migration nên tối thiểu là kiểm trong migration + test).

Đổi mã bằng **migration mới** (`CLAUDE.md` A.3: không sửa migration đã áp dụng), cập nhật tại chỗ `permission_code` theo bảng 3.3, nên `role_permission` không đổi. Migration phải chạy được trên DB sạch lẫn DB đã có seed cũ.

### 3.3 Đổi mã permission hiện có

| Cũ | Mới | App |
|---|---|---|
| `identity.user.manage`, `identity.role.approve`, `identity.policy.manage`, `identity.key.rotate` | giữ nguyên | identity |
| `booking.view`, `booking.sell.counter`, `booking.change`, `booking.cancel` | `ticket.booking.view`, `ticket.booking.sell_counter`, `ticket.booking.change`, `ticket.booking.cancel` | ticket |
| `ticket.reissue` | `ticket.ticket.reissue` | ticket |
| `refund.request`, `refund.approve` | `ticket.refund.request`, `ticket.refund.approve` | ticket |
| `trip.view`, `trip.manage` | `ticket.trip.view`, `ticket.trip.manage` | ticket |
| `ops.run.manage`, `ops.run.cancel` | `ticket.ops_run.manage`, `ticket.ops_run.cancel` | ticket |
| `pos.shift.manage` | `ticket.pos_shift.manage` | ticket |
| `pricing.*`, `promotion.*`, `campaign.*`, `content.manage` | `ticket.pricing.*`, `ticket.promotion.*`, `ticket.campaign.*`, `ticket.content.manage` | ticket |
| `customer.view` | `ticket.customer.view` | ticket |
| `support.case.handle`, `support.case.escalate` | `ticket.support_case.handle`, `ticket.support_case.escalate` | ticket |
| `report.sales.view`, `report.marketing.view`, `report.finance.view` | `ticket.sales_report.view`, `ticket.marketing_report.view`, `ticket.finance_report.view` | ticket |
| `reconciliation.manage` | `ticket.reconciliation.manage` | ticket |
| `audit.log.view` | `ticket.audit_log.view` | ticket |

`ticket.campaign.manage` (mô tả cũ "gửi thông báo hàng loạt") là chiến dịch marketing của Ticket; việc gửi đi qua API client của Notification Hub, không phải quyền vận hành Notification Hub. Sửa mô tả cho rõ.

Role hiện có (`SYSTEM_ADMIN`, `USER_ADMIN`) thuộc app `identity`; 15 role nghiệp vụ còn lại thuộc app `ticket`. Hằng số trong `AdminPermissionGuard` và mọi chỗ dùng mã cũ (code, test, `CLAUDE.md` phần B) cập nhật theo.

## 4. Permission và role của Notification Hub

Permission (app `notification`):

| Mã | Ý nghĩa |
|---|---|
| `notification.dashboard.view` | Dashboard sản lượng, tỉ lệ theo kênh |
| `notification.message.view` | Tra cứu notification, timeline (nội dung đã che PII/OTP như spec) |
| `notification.message.resend` | Gửi lại notification lỗi |
| `notification.template.view` | Xem template |
| `notification.template.manage` | Tạo, sửa, xem trước, tắt template |
| `notification.channel.view` | Xem cấu hình kênh/provider (secret luôn che) |
| `notification.channel.manage` | Sửa cấu hình provider, thay secret, test kết nối, bật/tắt |
| `notification.client.manage` | Quản lý client gửi (secret, rate limit, scope) |
| `notification.alert.manage` | Rule cảnh báo, người nhận cảnh báo |
| `notification.audit.view` | Nhật ký thay đổi cấu hình |

Role (realm `ticket-staff`, app `notification`, không có `required_scope_keys`):

| Role | Nhạy cảm | Permission |
|---|---|---|
| `NOTIFICATION_ADMIN` | có (bốn mắt + MFA) | tất cả ở trên |
| `NOTIFICATION_TEMPLATE_EDITOR` | không | `dashboard.view`, `template.view`, `template.manage` |
| `NOTIFICATION_SUPPORT` | không | `dashboard.view`, `message.view`, `message.resend`, `template.view` |
| `NOTIFICATION_AUDITOR` | không | `dashboard.view`, `message.view`, `template.view`, `channel.view`, `audit.view` |

Ánh xạ với spec cũ: `ADMIN` → `NOTIFICATION_ADMIN`, `TEMPLATE_EDITOR` → `NOTIFICATION_TEMPLATE_EDITOR`, `SUPPORT_VIEWER` → `NOTIFICATION_SUPPORT`. Quyền ghi chính xác của từng màn hình console phải khớp bảng trên; builder rà lại từng endpoint trong `contracts/console-api.openapi.yaml` để gắn permission.

Role không bắt buộc là "đúng một": một nhân viên có thể giữ nhiều role Notification.

`notification.message.resend` và `notification.client.manage` hiện chưa có endpoint trong `console-api.openapi.yaml`. Phạm vi này chỉ khai báo sẵn mã permission và gắn vào role; thêm tính năng gửi lại và màn quản lý client là việc riêng của Notification Hub. *(quyết định của tôi)*

## 5. Onboard nhân viên vào application

### 5.1 Vai trò `APP_ACCESS_MANAGER`

- Thuộc app `identity`, realm `ticket-staff`, `is_sensitive = true` (gán qua bốn mắt, cần MFA).
- Permission mới:
  - `identity.app_access.grant`: gán/thu hồi role thuộc các application trong phạm vi; xem ma trận role của các application đó.
  - `identity.app_access.approve`: duyệt/từ chối yêu cầu gán role nhạy cảm và rà soát định kỳ cho các application trong phạm vi.
  - `identity.staff.view`: tìm nhân viên trong danh bạ (`GET /api/v1/admin/users`) để chọn người cấp quyền. Không gồm tạo, sửa, vô hiệu tài khoản.
- Phân vai đã chốt: **nhân sự tạo tài khoản, `APP_ACCESS_MANAGER` cấp quyền**, hai người khác nhau. `APP_ACCESS_MANAGER` không tạo trước (`POST /admin/users`) hay vô hiệu tài khoản. Vai trò của nhân sự và việc đồng bộ tài khoản sang authentik thuộc tài liệu thiết kế thứ hai (mục 2, không phải mục tiêu).
- `required_scope_keys = {applications}`. Scope là danh sách `app_code`, ví dụ `{"applications":["notification","file"]}`; giá trị `"*"` nghĩa là mọi application trừ `identity`.
- Không bao giờ cấp được role của app `identity` (kể cả `APP_ACCESS_MANAGER`). Role của `identity` vẫn chỉ do người có `identity.user.manage` gán, như hiện nay.

### 5.2 Quy tắc kiểm quyền khi gán / thu hồi / duyệt / rà soát

Với role đích R thuộc application A:

- A = `identity`: yêu cầu `identity.user.manage` (gán/thu hồi) hoặc `identity.role.approve` (duyệt/rà soát) như hiện nay.
- A ≠ `identity`:
  - Gán/thu hồi: được phép nếu người gọi có `identity.user.manage` (giữ quyền của `USER_ADMIN` như cũ), **hoặc** có một role ACTIVE mang `identity.app_access.grant` mà scope `applications` chứa A hoặc `"*"`.
  - Duyệt/từ chối/rà soát, xem hàng chờ duyệt: được phép nếu người gọi có `identity.role.approve` (như cũ), **hoặc** có một role ACTIVE mang `identity.app_access.approve` mà scope chứa A hoặc `"*"`. `identity.user.manage` **không** cho quyền duyệt.
- Người đi theo đường `app_access` không được gán role cho chính mình (`IDN-4031`). Tự thu hồi role của mình được phép. Hành vi của `USER_ADMIN`/`SYSTEM_ADMIN` giữ nguyên như hiện nay. *(quyết định của tôi)*
- Quy tắc sẵn có giữ nguyên: step-up (`requireRecent`) cho thao tác ghi, người duyệt khác người yêu cầu và người được gán, không tự rà soát quyền của mình, role nhạy cảm qua bốn mắt rồi `PENDING_MFA`.
- Phạm vi phải đọc theo từng role (`AuthzContextView.roles`), không dùng bản gộp `attrs` (bản gộp mất liên kết role–phạm vi).
- Danh sách chờ duyệt và danh sách cần rà soát trả về cho một người chỉ gồm các application trong phạm vi của họ.

`AdminPermissionGuard` hiện chỉ kiểm "có permission"; cần thêm kiểm "có permission trên application A". Vị trí đặt logic này (guard ở `shared` hay trong `RbacService`) để builder quyết theo ràng buộc ArchUnit/Modulith.

### 5.3 API quản trị

Giữ các endpoint `/api/v1/admin/...` hiện có, đổi điều kiện quyền theo 5.2. Bổ sung:

- `GET /api/v1/admin/users` (danh bạ): chấp nhận thêm `identity.staff.view` bên cạnh `identity.user.manage`. `POST /admin/users` giữ nguyên `identity.user.manage`.
- `GET /api/v1/admin/applications`: danh sách application người gọi quản lý được.
- `GET /api/v1/admin/role-matrix?app=<app_code>`: lọc theo application (bỏ trống thì mọi application người gọi quản lý được).
- `RoleView` và `AssignmentRequestView` thêm trường `application`.

## 6. Token và cách portal/micro frontend đọc quyền

- Token nhân viên giữ cấu trúc hiện tại (`roles`, `perms`, `attrs`, `aud = ticket-platform`), `perms` chứa mã mới có tiền tố app. Mỗi application chỉ quan tâm permission có tiền tố của mình.
- **Quyết định của tôi (builder có thể xem lại):** chưa tách token theo audience. Với số permission dự kiến (vài chục mỗi app, một nhân viên thường chỉ giữ vài role), kích thước token chấp nhận được. Thêm một test/cảnh báo khi `perms` của một token vượt 200 mục; vượt thì đó là tín hiệu làm token theo audience ở giai đoạn sau.
- Endpoint mới cho frontend: `GET /api/v1/me/authz?app=<app_code>` (token nhân viên), trả `{application, roles[], permissions[], scope}` của riêng application đó, đọc từ DB (không từ claim) để thấy thay đổi ngay. Portal/micro frontend dùng endpoint này hoặc đọc `perms` trong token; mỗi route/menu khai báo permission cần có.
- Độ trễ thu hồi: claim đọc lại từ rbac mỗi lần cấp/refresh, nên thu hồi role có hiệu lực trong ≤ 15 phút với resource server đọc `perms` từ token (giống hiện nay; thu hồi role không thu hồi phiên). Cần tức thời thì vô hiệu tài khoản (≤ 60 giây qua denylist) hoặc resource server gọi `authz-context`. Không đổi trong phạm vi này.
- Policy realm nhân viên có `roles.sensitive` là danh sách mã role; thêm `NOTIFICATION_ADMIN`, `APP_ACCESS_MANAGER` vào seed policy nếu policy còn dùng danh sách này (nguồn chính vẫn là cờ `role.is_sensitive`).
- `staff_group_role_mapping` (group SSO → role) không đổi; chỉ role không nhạy cảm, không cần scope mới tự cấp được, nên `APP_ACCESS_MANAGER` và `NOTIFICATION_ADMIN` không bao giờ tự cấp qua group.

## 7. Thay đổi phía Notification Hub (cập nhật spec, chưa có code)

- Bỏ `pnh_operators`, `POST /console/api/auth/login|logout` bằng mật khẩu, seed `admin/editor/support`.
- Console đăng nhập bằng SSO nhân viên của Identity (`/backoffice/v1/auth/sso/login?channel=BO`); backend Notification Hub là resource server: kiểm JWT bằng JWKS `/t/ticket-staff/.well-known/jwks.json`, `iss`, `aud`, hạn, và kiểm phiên bị thu hồi theo cơ chế Identity đang khuyến nghị cho resource server (introspect hoặc denylist; builder chọn theo `CLAUDE.md` của identity-service).
- Mỗi endpoint `/console/api/**` khai báo permission `notification.*` cần có (method security), không kiểm theo role.
- `GET /console/api/me` trả thông tin người dùng và permission (lấy từ token hoặc gọi `/api/v1/me/authz?app=notification`).
- Frontend: thay `RequireRole`/lọc navbar theo role bằng lọc theo permission.
- Audit `actor`: `sub` (user id) kèm mã nhân viên nếu có, thay cho username cục bộ.
- Cập nhật tương ứng: `research.md` R12, `data-model.md` (OperatorRole, `pnh_operators`), `tasks.md` T025, T029, T039, T040, T048, T049, T159, `quickstart.md`, `contracts/console-api.openapi.yaml`, `plan.md` (bỏ dòng "SSO… deferred").
- Chạy local: quickstart cần cách lấy token nhân viên (chạy identity-service local hoặc một issuer giả trong profile `local`); builder chọn.

## 8. Ràng buộc

- Tuân `CLAUDE.md` của identity-service: cấu trúc gói `api/application/domain/infrastructure`, ArchUnit + Modulith, đổi thiết kế thì sửa phần B trong cùng commit.
- Migration Flyway theo quy ước tên `VyyyyMMddHHmm__identity_*.sql`, kiểm trên PostgreSQL 16.
- Không làm yếu cơ chế bốn mắt, MFA, step-up, rà soát định kỳ, đồng bộ group SSO (role tự cấp theo group vẫn chỉ cho role không nhạy cảm, không cần scope).

## 9. Để lại cho builder

- Trigger DB hay kiểm ở code cho các bất biến ở 3.2.
- Vị trí đặt kiểm quyền theo application (5.2).
- Cách Notification Hub kiểm phiên bị thu hồi và cách chạy local với SSO.
- Mô tả tiếng Việt của permission mới.
