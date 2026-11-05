package vn.hsr.ticket.identity.rbac.domain;

import java.util.List;
import java.util.Set;

/** Vai trò. {@code sensitive}: cần duyệt bốn mắt và MFA. {@code application}: app_code sở hữu vai trò. {@code requiredScopeKeys}: khoá ABAC bắt buộc, ví dụ branchId. */
public record Role(int id, int tenantId, String code, boolean sensitive, List<String> requiredScopeKeys,
                   Set<String> permissions, String application) {
}
