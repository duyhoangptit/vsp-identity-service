package vn.hsr.ticket.identity.rbac.api;

import java.util.List;
import java.util.Set;
import java.util.UUID;

public interface RbacApi {

    /**
     * Gán vai trò. Vai trò thường có hiệu lực ngay; vai trò nhạy cảm tạo yêu cầu chờ duyệt bốn mắt.
     * Ném SCOPE_REQUIRED khi thiếu khoá phạm vi bắt buộc.
     */
    AssignmentOutcome assign(AssignRoleCommand command);

    /** Duyệt yêu cầu. Người duyệt phải khác người yêu cầu và người được gán. */
    void approve(UUID requestId, UUID approverId);

    /** Từ chối yêu cầu đang chờ. Không áp quy tắc bốn mắt: ai có quyền duyệt cũng được từ chối. */
    void reject(UUID requestId, UUID approverId);

    void revoke(String tenantCode, UUID userId, String roleCode, UUID revokedBy);

    /** Ma trận vai trò x permission của một realm. */
    List<RoleView> listRoles(String tenantCode);

    /** Yêu cầu gán vai trò nhạy cảm đang chờ duyệt của một realm. */
    List<AssignmentRequestView> pendingRequests(String tenantCode);

    /** Mã các vai trò đang ACTIVE của người dùng. */
    Set<String> activeRoleCodes(UUID userId);

    /** Tập quyền hiệu lực của người dùng, hợp của các vai trò ACTIVE. */
    Set<String> permissionsOf(UUID userId);

    /** Vai trò ACTIVE, permission và phạm vi ABAC hiện hành (claim token nhân viên, API authz-context). */
    AuthzContextView authzContext(UUID userId);
}
