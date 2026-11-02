package vn.hsr.ticket.identity.policy.domain;

import java.time.Instant;
import java.util.UUID;

/**
 * Một dòng {@code tenant_policy} (văn bản YAML gốc, chưa đọc).
 *
 * @param yaml null khi chỉ đọc danh sách version
 */
public record StoredPolicy(int version, String status, String yaml, UUID createdBy, Instant createdAt,
                           Instant effectiveFrom) {

    public static final String ACTIVE = "ACTIVE";
    public static final String ARCHIVED = "ARCHIVED";
}
