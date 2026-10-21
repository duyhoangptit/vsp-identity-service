package vn.hsr.ticket.identity.shared.infrastructure.security;

import java.time.Duration;
import java.util.List;
import org.springframework.data.redis.core.StringRedisTemplate;
import org.springframework.data.redis.core.script.DefaultRedisScript;

/** Bộ đếm Redis: INCR và đặt TTL ở lần đầu trong một script nguyên tử (không để lại khoá vĩnh viễn nếu mất kết nối). */
public final class RedisCounter {

    private static final DefaultRedisScript<Long> INCREMENT_WITH_TTL = new DefaultRedisScript<>("""
            local c = redis.call('INCR', KEYS[1])
            if redis.call('TTL', KEYS[1]) == -1 then
              redis.call('EXPIRE', KEYS[1], ARGV[1])
            end
            return c
            """, Long.class);

    private RedisCounter() {
    }

    /** @return giá trị bộ đếm sau khi tăng; TTL tính kể từ lần tăng đầu tiên. */
    public static long increment(StringRedisTemplate redis, String key, Duration ttl) {
        Long count = redis.execute(INCREMENT_WITH_TTL, List.of(key), String.valueOf(ttl.toSeconds()));
        return count == null ? 0 : count;
    }
}
