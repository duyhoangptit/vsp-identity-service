package vn.hsr.ticket.identity.policy.domain;

import java.util.Optional;
import vn.hsr.ticket.identity.policy.api.TenantPolicy;

public interface TenantPolicyRepository {

    /**
     * Policy {@code ACTIVE} của tenant, trường thiếu lấy từ {@code base}.
     *
     * @throws PolicyFormatException khi YAML sai cú pháp, sai kiểu hoặc giá trị ngoài miền cho phép
     */
    Optional<TenantPolicy> findActive(int tenantId, TenantPolicy base);
}
