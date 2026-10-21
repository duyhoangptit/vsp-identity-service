package vn.hsr.ticket.identity.staffbroker.domain;

import java.time.Duration;
import java.util.Optional;
import java.util.UUID;

/** Redis: {@code idn:oidc:{băm state}} (10 phút) và mã đổi token một lần (60 giây). Lấy ra là xoá. */
public interface SsoStorePort {

    void putState(String state, SsoState value, Duration ttl);

    Optional<SsoState> takeState(String state);

    void putCode(String code, UUID sessionId, Duration ttl);

    Optional<UUID> takeCode(String code);
}
