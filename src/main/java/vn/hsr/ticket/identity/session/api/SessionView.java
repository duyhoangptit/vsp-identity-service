package vn.hsr.ticket.identity.session.api;

import java.time.Instant;
import java.util.List;
import java.util.UUID;

public record SessionView(UUID id, UUID userId, int tenantId, String channel, String deviceRef,
                          List<String> authMethods, int authLevel, Instant createdAt, Instant expiresAt) {
}
