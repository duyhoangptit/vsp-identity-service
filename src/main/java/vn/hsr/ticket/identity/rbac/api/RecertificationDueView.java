package vn.hsr.ticket.identity.rbac.api;

import java.time.Instant;
import java.util.Map;
import java.util.UUID;

/** Vai trò nhạy cảm đang hiệu lực đã quá hạn rà soát. {@code grantedByUserId}: người cấp/duyệt lần hiện hành. */
public record RecertificationDueView(UUID userId, String roleCode, Map<String, Object> scope, Instant lastReviewedAt,
                                     Instant dueAt, String application, Instant grantedAt, UUID grantedByUserId) {

    public RecertificationDueView(UUID userId, String roleCode, Map<String, Object> scope, Instant lastReviewedAt,
                                  Instant dueAt, String application) {
        this(userId, roleCode, scope, lastReviewedAt, dueAt, application, null, null);
    }
}
