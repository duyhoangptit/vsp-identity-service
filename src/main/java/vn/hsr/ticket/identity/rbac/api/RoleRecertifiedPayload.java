package vn.hsr.ticket.identity.rbac.api;

import java.time.Instant;
import java.util.UUID;

/** {@code identity.role.recertified.v1}: người có quyền duyệt xác nhận vai trò vẫn cần thiết. */
public record RoleRecertifiedPayload(UUID userId, String roleCode, UUID recertifiedBy, Instant at) {
}
