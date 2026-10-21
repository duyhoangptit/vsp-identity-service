package vn.hsr.ticket.identity.session.api;

import java.time.Instant;
import java.util.UUID;

public record SessionRevokedPayload(UUID sessionId, UUID userId, String reason, Instant revokedAt) {
}
