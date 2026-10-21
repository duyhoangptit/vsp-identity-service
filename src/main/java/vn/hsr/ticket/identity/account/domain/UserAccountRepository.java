package vn.hsr.ticket.identity.account.domain;

import java.util.Optional;
import java.util.UUID;

public interface UserAccountRepository {

    UserAccount save(UserAccount account);

    Optional<UserAccount> findById(UUID id);

    Optional<UserAccount> findByIdentifier(int tenantId, IdentifierType type, byte[] valueHash);
}
