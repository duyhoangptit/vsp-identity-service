package vn.hsr.ticket.identity.rbac.api;

import java.time.Instant;
import java.util.Map;
import java.util.UUID;

/** Vai trò nhạy cảm đang hiệu lực đã quá hạn rà soát. */
public record RecertificationDueView(UUID userId, String roleCode, Map<String, Object> scope, Instant lastReviewedAt,
                                     Instant dueAt,
                                     String application) {
}
