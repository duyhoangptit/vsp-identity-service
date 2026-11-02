package vn.hsr.ticket.identity.policy.api;

import java.time.Instant;
import java.util.UUID;

/**
 * Sự kiện {@code identity.policy.changed.v1}: dấu vết audit khi công bố policy. Không mang YAML, chỉ mang SHA-256 để
 * đối chiếu với dòng {@code tenant_policy}.
 *
 * @param previousVersion 0 khi trước đó tenant chưa có policy
 */
public record PolicyChangedPayload(String tenant, int version, int previousVersion, String yamlSha256,
                                   UUID changedBy, Instant changedAt) {
}
