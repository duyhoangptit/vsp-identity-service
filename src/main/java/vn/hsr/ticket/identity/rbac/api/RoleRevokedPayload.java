package vn.hsr.ticket.identity.rbac.api;

import java.time.Instant;
import java.util.UUID;

public record RoleRevokedPayload(UUID userId, String roleCode, UUID revokedBy, Instant at) {
}
