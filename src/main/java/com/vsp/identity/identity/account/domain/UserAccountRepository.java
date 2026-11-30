package com.vsp.identity.account.domain;

import java.time.Instant;
import java.util.List;
import java.util.Optional;
import java.util.UUID;

public interface UserAccountRepository {

    UserAccount save(UserAccount account);

    Optional<UserAccount> findById(UUID id);

    /** Id các tài khoản của realm ở trạng thái {@code status} (lọc danh bạ nhân viên). */
    java.util.Set<UUID> findIdsByStatus(int tenantId, String status);

    /** Trạng thái của các tài khoản thuộc realm {@code tenantId} trong {@code ids}; id không có hoặc khác realm thì vắng. */
    java.util.Map<UUID, AccountStatus> findStatuses(int tenantId, java.util.Collection<UUID> ids);

    Optional<UserAccount> findByIdentifier(int tenantId, IdentifierType type, byte[] valueHash);

    /**
     * Tài khoản ACTIVE của realm không đăng nhập từ trước {@code cutoff} (chưa đăng nhập lần nào thì tính từ lúc tạo),
     * tối đa {@code limit} dòng.
     */
    List<UUID> findInactiveIds(int tenantId, Instant cutoff, int limit);
}
