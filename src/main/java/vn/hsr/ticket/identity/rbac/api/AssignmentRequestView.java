package vn.hsr.ticket.identity.rbac.api;

import java.time.Instant;
import java.util.Map;
import java.util.UUID;

public record AssignmentRequestView(UUID id, UUID userId, String roleCode, Map<String, Object> scope,
                                    UUID requestedBy, Instant createdAt,
                                    String application) {
}
