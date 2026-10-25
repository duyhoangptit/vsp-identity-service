package vn.hsr.ticket.identity.credential.domain;

import java.util.Optional;
import java.util.UUID;

public interface CredentialRepository {

    Optional<PasswordCredential> findPassword(UUID userId);

    void savePassword(PasswordCredential credential);

    void deletePassword(UUID userId);
}
