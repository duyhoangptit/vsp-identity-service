package vn.hsr.ticket.identity.mfa.infrastructure.redis;

import java.time.Duration;
import java.time.Instant;
import java.util.Base64;
import java.util.List;
import java.util.Optional;
import org.springframework.data.redis.core.StringRedisTemplate;
import org.springframework.data.redis.core.script.DefaultRedisScript;
import vn.hsr.ticket.identity.mfa.api.OtpPurpose;
import vn.hsr.ticket.identity.mfa.domain.OtpRecord;
import vn.hsr.ticket.identity.mfa.domain.OtpStorePort;
import vn.hsr.ticket.identity.shared.infrastructure.security.RedisCounter;

public class RedisOtpStore implements OtpStorePort {

    /** KEYS: bản ghi, khoá. ARGV: băm base64. Bản ghi có dạng "hashBase64|issuedMs|expiresMs". */
    private static final DefaultRedisScript<Long> CONSUME_IF_MATCHES = new DefaultRedisScript<>("""
            if redis.call('EXISTS', KEYS[2]) == 1 then return 0 end
            local v = redis.call('GET', KEYS[1])
            if not v then return 0 end
            local h = string.match(v, '^([^|]*)|')
            if h == ARGV[1] then
              redis.call('DEL', KEYS[1])
              return 1
            end
            return 0
            """, Long.class);

    private final StringRedisTemplate redis;

    public RedisOtpStore(StringRedisTemplate redis) {
        this.redis = redis;
    }

    private static String key(String kind, String key, OtpPurpose purpose) {
        return "idn:otp:" + kind + ":" + purpose + ":" + key;
    }

    @Override
    public void put(String key, OtpPurpose purpose, OtpRecord record, Duration ttl) {
        String value = Base64.getEncoder().encodeToString(record.codeHash()) + "|" + record.issuedAt().toEpochMilli()
                + "|" + record.expiresAt().toEpochMilli();
        redis.opsForValue().set(key("rec", key, purpose), value, ttl);
    }

    @Override
    public Optional<OtpRecord> get(String key, OtpPurpose purpose) {
        String value = redis.opsForValue().get(key("rec", key, purpose));
        if (value == null) {
            return Optional.empty();
        }
        String[] parts = value.split("\\|");
        return Optional.of(new OtpRecord(Base64.getDecoder().decode(parts[0]),
                Instant.ofEpochMilli(Long.parseLong(parts[1])), Instant.ofEpochMilli(Long.parseLong(parts[2]))));
    }

    @Override
    public void delete(String key, OtpPurpose purpose) {
        redis.delete(key("rec", key, purpose));
    }

    @Override
    public boolean consumeIfMatches(String key, OtpPurpose purpose, byte[] codeHash) {
        Long consumed = redis.execute(CONSUME_IF_MATCHES, List.of(key("rec", key, purpose), key("lock", key, purpose)),
                Base64.getEncoder().encodeToString(codeHash));
        return consumed != null && consumed == 1L;
    }

    @Override
    public int incrementFailures(String key, OtpPurpose purpose, Duration ttl) {
        return (int) RedisCounter.increment(redis, key("fail", key, purpose), ttl);
    }

    @Override
    public void resetFailures(String key, OtpPurpose purpose) {
        redis.delete(key("fail", key, purpose));
    }

    @Override
    public void lock(String key, OtpPurpose purpose, Duration duration) {
        redis.opsForValue().set(key("lock", key, purpose), "1", duration);
    }

    @Override
    public Optional<Duration> lockRemaining(String key, OtpPurpose purpose) {
        Long ttl = redis.getExpire(key("lock", key, purpose));
        return ttl != null && ttl > 0 ? Optional.of(Duration.ofSeconds(ttl)) : Optional.empty();
    }
}
