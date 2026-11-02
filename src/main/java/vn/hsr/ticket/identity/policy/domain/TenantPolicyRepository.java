package vn.hsr.ticket.identity.policy.domain;

import java.util.List;
import java.util.Optional;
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
     * Như {@link #findActiveDocument} nhưng khoá dòng tới hết transaction, để hai lượt công bố không cùng đè lên một
     * version.
     */
    Optional<StoredPolicy> lockActive(int tenantId);

    Optional<StoredPolicy> findVersion(int tenantId, int version);

    /** Mọi version, mới nhất trước, không kèm YAML. */
    List<StoredPolicy> history(int tenantId);

    /** 0 khi tenant chưa có dòng nào. */
    int maxVersion(int tenantId);

    /**
     * Chuyển bản ACTIVE hiện tại (nếu có) sang ARCHIVED rồi thêm {@code policy} ở trạng thái ACTIVE, trong transaction
     * của người gọi.
     *
     * @throws vn.hsr.ticket.identity.shared.kernel.DomainException VERSION_CONFLICT khi lượt khác vừa ghi cùng version
     */
    void activate(int tenantId, StoredPolicy policy);
}
