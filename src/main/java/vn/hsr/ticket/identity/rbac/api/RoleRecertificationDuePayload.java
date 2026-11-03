package vn.hsr.ticket.identity.rbac.api;

import java.time.Instant;
import java.util.UUID;

/**
 * {@code identity.role.recertification_due.v1}: vai trò nhạy cảm đã quá hạn rà soát (BR-242). {@code lastReviewedAt}:
 * lần rà soát gần nhất, chưa rà soát thì lúc vai trò có hiệu lực; {@code dueAt}: hạn rà soát đã qua.
 */
public record RoleRecertificationDuePayload(UUID userId, String roleCode, Instant lastReviewedAt, Instant dueAt) {
}
