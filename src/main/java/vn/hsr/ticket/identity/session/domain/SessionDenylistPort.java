package vn.hsr.ticket.identity.session.domain;

import java.time.Duration;
import java.time.Instant;
import java.util.Optional;
import java.util.UUID;

/** Denylist trong Redis cho access token còn hạn: TTL bằng thời hạn access token còn lại tối đa. */
public interface SessionDenylistPort {

    void denySession(UUID sessionId, Duration ttl);

    boolean isSessionDenied(UUID sessionId);

    /**
     * Đặt mốc thu hồi theo người dùng: resource server từ chối access token có {@code iat <= notBefore}.
     * Mốc chỉ tiến lên. Khoá hết hạn sau {@code ttl} vì mọi token cũ đã tự hết hạn.
     */
    void denyUser(UUID userId, Instant notBefore, Duration ttl);

    Optional<Instant> userDeniedSince(UUID userId);
}
