package vn.hsr.ticket.identity.account.domain;

import java.time.Instant;
import java.util.List;
import java.util.Optional;
import java.util.UUID;

public interface UserAccountRepository {

    UserAccount save(UserAccount account);

    Optional<UserAccount> findById(UUID id);

    Optional<UserAccount> findByIdentifier(int tenantId, IdentifierType type, byte[] valueHash);

    /**
     * Tài khoản ACTIVE của realm không đăng nhập từ trước {@code cutoff} (chưa đăng nhập lần nào thì tính từ lúc tạo),
     * tối đa {@code limit} dòng.
     */
    List<UUID> findInactiveIds(int tenantId, Instant cutoff, int limit);
}
