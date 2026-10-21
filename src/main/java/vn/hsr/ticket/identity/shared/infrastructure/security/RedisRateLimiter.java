package vn.hsr.ticket.identity.shared.infrastructure.security;

import java.time.Clock;
import java.time.Duration;
import java.time.Instant;
import java.util.concurrent.ConcurrentHashMap;
import org.slf4j.Logger;
import org.slf4j.LoggerFactory;
import org.springframework.dao.QueryTimeoutException;
import org.springframework.data.redis.RedisConnectionFailureException;
import org.springframework.data.redis.core.StringRedisTemplate;
import vn.hsr.ticket.identity.shared.port.RateLimiterPort;

/**
 * Giới hạn tần suất cửa sổ cố định: INCR và đặt TTL nguyên tử ở lần đầu. Khi Redis lỗi, chuyển sang bộ đếm cục bộ
 * theo từng instance (CLAUDE.md mục 10.3). Ngưỡng cục bộ = limit / (2 x số instance dự kiến), nên tổng toàn cụm
 * không vượt quá một nửa ngưỡng gốc. Bộ nhớ cục bộ có trần; đầy mà không dọn được thì từ chối khoá mới.
 */
public class RedisRateLimiter implements RateLimiterPort {

    private static final Logger LOG = LoggerFactory.getLogger(RedisRateLimiter.class);
    private static final int PURGE_EVERY = 1000;

    private record Window(int count, Instant expiresAt) {
    }

    private final StringRedisTemplate redis;
    private final Clock clock;
    private final ConcurrentHashMap<String, Window> local = new ConcurrentHashMap<>();
    private final int expectedInstances;
    private final int maxLocalKeys;
    private int calls;

    public RedisRateLimiter(StringRedisTemplate redis, Clock clock, int expectedInstances, int maxLocalKeys) {
        this.redis = redis;
        this.clock = clock;
        this.expectedInstances = Math.max(1, expectedInstances);
        this.maxLocalKeys = Math.max(1, maxLocalKeys);
    }

    @Override
    public boolean tryAcquire(String key, int limit, Duration window) {
        try {
            return RedisCounter.increment(redis, "idn:rl:" + key, window) <= limit;
        } catch (RedisConnectionFailureException | QueryTimeoutException e) {
            LOG.warn("Redis lỗi, dùng giới hạn cục bộ: {}", e.getClass().getSimpleName());
            return tryAcquireLocal(key, Math.max(1, limit / (2 * expectedInstances)), window);
        }
    }

    private boolean tryAcquireLocal(String key, int limit, Duration window) {
        Instant now = clock.instant();
        purgeExpired(now);
        if (!local.containsKey(key) && local.size() >= maxLocalKeys) {
            local.values().removeIf(w -> !now.isBefore(w.expiresAt()));
            if (local.size() >= maxLocalKeys) {
                return false;
            }
        }
        Window current = local.compute(key, (k, w) -> w == null || !now.isBefore(w.expiresAt())
                ? new Window(1, now.plus(window))
                : new Window(w.count() + 1, w.expiresAt()));
        return current.count() <= limit;
    }

    private synchronized void purgeExpired(Instant now) {
        if (++calls % PURGE_EVERY == 0) {
            local.values().removeIf(w -> !now.isBefore(w.expiresAt()));
        }
    }
}
