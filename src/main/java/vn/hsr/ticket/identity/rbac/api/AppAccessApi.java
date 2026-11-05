package vn.hsr.ticket.identity.rbac.api;

import java.util.Set;
import java.util.UUID;

/**
 * Quyền cấp/duyệt vai trò theo application (spec 5.2). Quyền của người gọi đọc từ vai trò ACTIVE trong DB, phạm vi
 * {@code applications} đọc theo từng vai trò (không dùng bản gộp {@code attrs}). Vai trò của app {@code identity} chỉ
 * đi đường GLOBAL ({@link #GLOBAL_GRANT}/{@link #GLOBAL_APPROVE}); app khác thêm đường APP_* trong phạm vi.
 */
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
