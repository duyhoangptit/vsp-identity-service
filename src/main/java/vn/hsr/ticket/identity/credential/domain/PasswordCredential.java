package vn.hsr.ticket.identity.credential.domain;

import java.time.Instant;
import java.util.UUID;

public record PasswordCredential(UUID userId, String hash, int paramsVersion, boolean changeRequired,
                                 Instant changedAt) {

    @Override
    public String toString() {
        return "PasswordCredential[userId=" + userId + "]";
    }
}
