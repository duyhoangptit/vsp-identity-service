package vn.hsr.ticket.identity.staffbroker.api;

import java.time.Instant;
import java.util.List;
import java.util.Map;
import vn.hsr.ticket.identity.rbac.api.AssignmentRequestView;
import vn.hsr.ticket.identity.shared.port.StaffRefPort.StaffRef;
import java.util.Set;
import java.util.UUID;

/**
 * Danh bạ nhân viên cho màn quản trị ({@code GET/POST /api/v1/admin/users}, CLAUDE.md mục 8.2). Chỉ realm nhân viên;
 * tìm khách hàng không thuộc Identity (hồ sơ khách ở passenger).
 */
public interface StaffDirectoryApi {

    /** Tìm theo tên (không phân biệt dấu, chứa chuỗi) hoặc đúng mã nhân viên; {@code q} rỗng thì liệt kê tất cả. */
    StaffPage search(String q, int page, int size);

    /**
     * Tạo trước tài khoản nhân viên (PENDING) để gán vai trò trước lần SSO đầu; lần SSO đầu có cùng mã nhân viên sẽ gắn
     * vào tài khoản này. Phát {@code identity.user.provisioned.v1}.
     *
     * @throws vn.hsr.ticket.identity.shared.kernel.DomainException VALIDATION_FAILED, IDENTIFIER_EXISTS (mã đã có)
     */
    UUID provision(ProvisionStaffCommand command);

    /**
     * Chi tiết một nhân viên: hồ sơ, trạng thái, mọi vai trò chưa thu hồi, yêu cầu đang chờ duyệt. Tài khoản không có
     * {@code staff_profile} thì mã, tên, phòng ban là null. Người gọi kiểm realm trước.
     *
     * @throws vn.hsr.ticket.identity.shared.kernel.DomainException NOT_FOUND nếu không có tài khoản
     */
    StaffDetail detail(UUID userId);

    record StaffDetail(UUID userId, String employeeCode, String displayName, String departmentCode, String status,
                       String disabledReason, Instant lastLoginAt, Instant createdAt, boolean ssoLinked,
                       List<StaffRoleView> roles, List<AssignmentRequestView> pendingRequests) {

        @Override
        public String toString() {
            return "StaffDetail[userId=" + userId + "]";
        }
    }

    /** {@code grantedBy}: người gán, với vai trò nhạy cảm là người duyệt; null khi cấp theo group SSO. */
    record StaffRoleView(String roleCode, String nameVi, String application, boolean sensitive, String status,
                         Map<String, Object> scope, String grantSource, String grantReason, StaffRef grantedBy,
                         Instant grantedAt, Instant lastRecertifiedAt) {
    }

    record ProvisionStaffCommand(String employeeCode, String displayName, String departmentCode, UUID provisionedBy) {

        @Override
        public String toString() {
            return "ProvisionStaffCommand[employeeCode=" + employeeCode + "]";
        }
    }

    /** {@code ssoLinked=false}: tài khoản tạo trước, nhân viên chưa SSO lần nào. */
    record StaffSummary(UUID userId, String employeeCode, String displayName, String departmentCode, String status,
                        Set<String> roles, boolean ssoLinked) {

        @Override
        public String toString() {
            return "StaffSummary[userId=" + userId + "]";
        }
    }

    record StaffPage(List<StaffSummary> items, long total, int page, int size) {
    }
}
