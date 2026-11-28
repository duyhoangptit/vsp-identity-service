package vn.hsr.ticket.identity.rbac.api;

import java.time.Instant;
import java.util.Map;
import java.util.UUID;

/**
 * Một vai trò chưa thu hồi của người dùng (mọi trạng thái trừ REVOKED). {@code grantedByUserId}: người gán, với vai trò
 * nhạy cảm là người duyệt; null khi cấp theo group SSO.
 */
public record UserRoleView(String roleCode, String nameVi, String application, boolean sensitive, String status,
                           Map<String, Object> scope, String grantSource, String grantReason, UUID grantedByUserId,
                           Instant grantedAt, Instant lastRecertifiedAt) {
}
