package vn.hsr.ticket.identity.auth.api;

import java.time.Instant;
import java.util.UUID;

public record LoginSucceededPayload(UUID userId, UUID sessionId, String tenant, String channel, String method,
                                    String requestId, Instant at) {
}
