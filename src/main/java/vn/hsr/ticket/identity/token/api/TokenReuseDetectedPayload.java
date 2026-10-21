package vn.hsr.ticket.identity.token.api;

import java.time.Instant;
import java.util.UUID;

public record TokenReuseDetectedPayload(UUID sessionId, UUID userId, String channel, Instant detectedAt) {
}
