package vn.hsr.ticket.identity.rbac.api;

import java.time.Instant;
import java.util.UUID;

/** {@code identity.permission.changed.v1}. {@code change}: CREATED, UPDATED, DELETED. */
public record PermissionChangedPayload(String permissionCode, String application, String change, UUID changedBy,
                                       Instant at) {
}
