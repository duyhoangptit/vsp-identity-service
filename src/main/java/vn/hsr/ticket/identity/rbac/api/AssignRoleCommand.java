package vn.hsr.ticket.identity.rbac.api;

import java.util.Map;
import java.util.UUID;

/** {@code reason}: lý do người gán nhập (tuỳ chọn, tối đa 500 ký tự); không đi vào sự kiện. */
public record AssignRoleCommand(String tenantCode, UUID userId, String roleCode, Map<String, Object> scope,
                                UUID requestedBy, String reason) {

    public AssignRoleCommand(String tenantCode, UUID userId, String roleCode, Map<String, Object> scope,
                             UUID requestedBy) {
        this(tenantCode, userId, roleCode, scope, requestedBy, null);
    }
}
