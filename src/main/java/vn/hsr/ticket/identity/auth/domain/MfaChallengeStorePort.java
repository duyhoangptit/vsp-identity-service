package vn.hsr.ticket.identity.auth.domain;

import java.time.Duration;
import java.util.Optional;

/** Trạng thái đăng nhập đang chờ MFA (idn:mfa:{băm token}, TTL 5 phút). */
public interface MfaChallengeStorePort {

    void put(String mfaToken, PendingMfa pending, Duration ttl);

    Optional<PendingMfa> get(String mfaToken);

    void delete(String mfaToken);
}
