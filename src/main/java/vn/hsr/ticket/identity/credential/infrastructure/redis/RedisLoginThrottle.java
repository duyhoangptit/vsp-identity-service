package vn.hsr.ticket.identity.credential.infrastructure.redis;

import java.time.Duration;
import java.util.Optional;
import java.util.UUID;
import org.springframework.data.redis.core.StringRedisTemplate;
import vn.hsr.ticket.identity.credential.domain.LoginThrottlePort;
import vn.hsr.ticket.identity.shared.infrastructure.security.RedisCounter;

public class RedisLoginThrottle implements LoginThrottlePort {

    private final StringRedisTemplate redis;

    public RedisLoginThrottle(StringRedisTemplate redis) {
        this.redis = redis;
    }

    private static String lockKey(UUID userId) {
        return "idn:lock:" + userId;
    }

    private static String failKey(UUID userId) {
        return "idn:pwfail:" + userId;
    }

    @Override
    public Optional<Duration> lockRemaining(UUID userId) {
        Long ttl = redis.getExpire(lockKey(userId));
        return ttl != null && ttl > 0 ? Optional.of(Duration.ofSeconds(ttl)) : Optional.empty();
    }

    @Override
    public int recordFailure(UUID userId, Duration window) {
        return (int) RedisCounter.increment(redis, failKey(userId), window);
    }

    @Override
    public void lock(UUID userId, Duration duration) {
        redis.opsForValue().set(lockKey(userId), "1", duration);
    }

    @Override
    public void unlock(UUID userId) {
        redis.delete(java.util.List.of(lockKey(userId), failKey(userId)));
    }

    @Override
    public void reset(UUID userId) {
        redis.delete(failKey(userId));
    }
}
