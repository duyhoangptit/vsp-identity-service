package vn.hsr.ticket.identity.session.infrastructure.redis;

import java.time.Duration;
import java.time.Instant;
import java.util.Optional;
import java.util.UUID;
import org.springframework.data.redis.core.StringRedisTemplate;
import vn.hsr.ticket.identity.session.domain.SessionDenylistPort;

/** Resource server kiểm tra khoá này (hoặc gọi introspection) để loại access token của phiên đã thu hồi. */
public class RedisSessionDenylist implements SessionDenylistPort {

    private static final String PREFIX = "idn:deny:sid:";
    private static final String USER_PREFIX = "idn:deny:uid:";

    private final StringRedisTemplate redis;

    public RedisSessionDenylist(StringRedisTemplate redis) {
        this.redis = redis;
    }

    @Override
    public void denySession(UUID sessionId, Duration ttl) {
        redis.opsForValue().set(PREFIX + sessionId, "1", ttl);
    }

    @Override
    public boolean isSessionDenied(UUID sessionId) {
        return Boolean.TRUE.equals(redis.hasKey(PREFIX + sessionId));
    }

    @Override
    public void denyUser(UUID userId, Instant notBefore, Duration ttl) {
        // Đọc rồi ghi không nguyên tử; chấp nhận được vì hai lần thu hồi sát nhau đặt mốc xấp xỉ nhau.
        long mark = notBefore.getEpochSecond();
        if (userDeniedSince(userId).map(current -> current.getEpochSecond() >= mark).orElse(false)) {
            return;
        }
        redis.opsForValue().set(USER_PREFIX + userId, String.valueOf(mark), ttl);
    }

    @Override
    public Optional<Instant> userDeniedSince(UUID userId) {
        String value = redis.opsForValue().get(USER_PREFIX + userId);
        return value == null ? Optional.empty() : Optional.of(Instant.ofEpochSecond(Long.parseLong(value)));
    }
}
