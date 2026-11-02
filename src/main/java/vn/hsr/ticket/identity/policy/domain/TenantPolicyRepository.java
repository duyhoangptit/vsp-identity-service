package vn.hsr.ticket.identity.policy.domain;

import java.time.Instant;
import java.util.List;
import java.util.Optional;
import java.util.UUID;
import vn.hsr.ticket.identity.policy.api.TenantPolicy;

public interface TenantPolicyRepository {

    /**
     * Policy {@code ACTIVE} của tenant, trường thiếu lấy từ {@code base}.
     *
     * @throws PolicyFormatException khi YAML sai cú pháp, sai kiểu hoặc giá trị ngoài miền cho phép
     */
    Optional<TenantPolicy> findActive(int tenantId, TenantPolicy base);

    /** Dòng ACTIVE kèm YAML gốc. */
    Optional<StoredPolicy> findActiveDocument(int tenantId);

    /**
     * Như {@link #findActiveDocument} nhưng khoá dòng tới hết transaction, để hai lượt đề xuất/duyệt không cùng đè lên
     * một version. Mọi thao tác ghi khoá dòng ACTIVE trước rồi mới tới dòng khác.
     */
    Optional<StoredPolicy> lockActive(int tenantId);

    Optional<StoredPolicy> findVersion(int tenantId, int version);

    /** Như {@link #findVersion}, khoá dòng tới hết transaction. */
    Optional<StoredPolicy> lockVersion(int tenantId, int version);

    /** Bản đang chờ duyệt (tối đa một). */
    Optional<StoredPolicy> findDraft(int tenantId);

    /** Mọi version, mới nhất trước, không kèm YAML. */
    List<StoredPolicy> history(int tenantId);

    /** 0 khi tenant chưa có dòng nào. */
    int maxVersion(int tenantId);

    /**
     * Thêm bản đề xuất ở trạng thái DRAFT.
     *
     * @throws vn.hsr.ticket.identity.shared.kernel.DomainException VERSION_CONFLICT khi lượt khác vừa ghi cùng version
     *         hoặc đã có bản chờ duyệt
     */
    void insertDraft(int tenantId, StoredPolicy draft);

    /** Chuyển bản ACTIVE hiện tại (nếu có) sang ARCHIVED rồi bản DRAFT {@code version} sang ACTIVE. */
    void activateDraft(int tenantId, int version, UUID approvedBy, Instant at);

    void rejectDraft(int tenantId, int version, UUID rejectedBy, Instant at);
}
