package vn.hsr.ticket.identity.token.domain;

import java.util.List;

public interface SigningKeyRepository {

    /** Khoá chưa RETIRED của realm (có trong JWKS). */
    List<SigningKey> findPublished(int tenantId);

    /** Như {@link #findPublished}, khoá các dòng tới hết transaction (chuyển trạng thái từ nhiều pod). */
    List<SigningKey> lockPublished(int tenantId);

    /**
     * @throws vn.hsr.ticket.identity.shared.kernel.DomainException VERSION_CONFLICT khi realm đã có khoá PENDING hoặc
     *         trùng kid
     */
    void insert(SigningKey key);

    /** Ghi trạng thái và các mốc thời gian theo {@code (tenantId, kid)}. */
    void update(SigningKey key);
}
