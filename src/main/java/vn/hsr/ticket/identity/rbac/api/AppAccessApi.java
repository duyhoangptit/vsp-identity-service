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

    /**
     * {@code GRANT}: gán vai trò (GLOBAL_GRANT hoặc APP_GRANT trong phạm vi); không tự cấp cho mình qua đường APP_*;
     * app {@code DISABLED} thì VALIDATION_FAILED. {@code REVOKE}: thu hồi, cùng quyền và phạm vi như GRANT nhưng được
     * tự thu hồi và không kiểm app tắt. {@code APPROVE}: duyệt/từ chối/rà soát (GLOBAL_APPROVE hoặc APP_APPROVE trong
     * phạm vi); không tự duyệt cho mình qua đường APP_*. {@code REJECT}: từ chối yêu cầu chờ duyệt, cùng quyền và phạm vi
     * như APPROVE nhưng không kiểm tự từ chối và không kiểm app tắt.
     */
    enum Action { GRANT, APPROVE, REVOKE, REJECT }

    /** Ném FORBIDDEN nếu caller không được làm action trên role (tenant, roleCode) cho targetUserId. */
    void requireForRole(UUID caller, String tenantCode, String roleCode, UUID targetUserId, Action action);

    /**
     * {@code action} là APPROVE hoặc REJECT trên role của yêu cầu (khác thì IllegalArgumentException); NOT_FOUND nếu
     * không có yêu cầu. APPROVE là cấp mới nên app {@code DISABLED} thì VALIDATION_FAILED (kiểm sau quyền) và không tự
     * duyệt cho mình qua đường APP_*; REJECT không kiểm hai điều này. Người tạo yêu cầu không APPROVE được yêu cầu đó
     * ở mọi đường (FORBIDDEN, bốn mắt); tự REJECT (rút) thì được.
     */
    void requireForRequest(UUID caller, UUID requestId, Action action);

    /**
     * Mã application caller được làm action, không xét trạng thái app (app {@code DISABLED} vẫn có để còn xem, rà soát,
     * thu hồi): có quyền GLOBAL thì mọi app (kể cả identity); phạm vi {@code "*"} thì mọi app trừ identity; mã cụ thể
     * thì các mã đó (trừ identity).
     */
    Set<String> applications(UUID caller, Action action);
}
