package vn.hsr.ticket.identity.rbac.api;

import java.time.Instant;
import java.util.List;
import java.util.UUID;

/** {@code identity.role.changed.v1}. {@code change}: CREATED, UPDATED, ARCHIVED. Danh sách mã đã sắp xếp. */
public record RoleChangedPayload(String roleCode, String application, String change, List<String> permissionsAdded,
                                 List<String> permissionsRemoved, boolean sensitive, UUID changedBy, Instant at) {
}
