package vn.hsr.ticket.identity.policy.domain;

import java.time.Instant;
import java.util.UUID;
import vn.hsr.ticket.identity.shared.kernel.DomainException;
import vn.hsr.ticket.identity.shared.kernel.IdentityError;

/**
 * Một dòng {@code tenant_policy} (văn bản YAML gốc, chưa đọc). Vòng đời: DRAFT (chờ duyệt) rồi ACTIVE hoặc REJECTED;
 * ACTIVE bị thay thì ARCHIVED.
 *
 * @param yaml        null khi chỉ đọc danh sách version
 * @param baseVersion version ACTIVE lúc đề xuất (0 nếu chưa có); null với dòng tạo trước khi có duyệt bốn mắt
 * @param createdBy   người đề xuất
 * @param decidedBy   người duyệt hoặc từ chối
 */
public record StoredPolicy(int version, String status, String yaml, Integer baseVersion, UUID createdBy,
                           Instant createdAt, UUID decidedBy, Instant decidedAt) {

    public static final String DRAFT = "DRAFT";
    public static final String ACTIVE = "ACTIVE";
    public static final String ARCHIVED = "ARCHIVED";
    public static final String REJECTED = "REJECTED";

    /** Bốn mắt: chỉ bản đang chờ, và người duyệt khác người đề xuất. */
    public void ensureApprovableBy(UUID approver) {
        ensurePending();
        if (approver.equals(createdBy)) {
            throw new DomainException(IdentityError.FORBIDDEN, "Người duyệt phải khác người đề xuất");
        }
    }

    public void ensurePending() {
        if (!DRAFT.equals(status)) {
            throw new DomainException(IdentityError.VALIDATION_FAILED, "Bản đề xuất đã được xử lý");
        }
    }
}
