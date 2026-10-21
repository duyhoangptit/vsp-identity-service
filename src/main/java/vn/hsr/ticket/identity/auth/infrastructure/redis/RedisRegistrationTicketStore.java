package vn.hsr.ticket.identity.auth.infrastructure.redis;

import java.nio.charset.StandardCharsets;
import java.security.MessageDigest;
import java.security.NoSuchAlgorithmException;
import java.time.Duration;
import java.util.HexFormat;
import java.util.List;
import org.springframework.data.redis.core.StringRedisTemplate;
import org.springframework.data.redis.core.script.DefaultRedisScript;
import vn.hsr.ticket.identity.auth.domain.RegistrationTicketPort;

/** Lưu băm của vé (không lưu vé thô) ở {@code idn:regticket:{sha256}}. */
public class RedisRegistrationTicketStore implements RegistrationTicketPort {

    private static final String PREFIX = "idn:regticket:";
    private static final DefaultRedisScript<Long> CONSUME = new DefaultRedisScript<>("""
            if redis.call('GET', KEYS[1]) == ARGV[1] then
              redis.call('DEL', KEYS[1])
              return 1
            end
            return 0
            """, Long.class);

    private final StringRedisTemplate redis;

    public RedisRegistrationTicketStore(StringRedisTemplate redis) {
        this.redis = redis;
    }

    @Override
    public void store(String ticket, String identifierKey, Duration ttl) {
        redis.opsForValue().set(key(ticket), identifierKey, ttl);
    }

    @Override
    public boolean consume(String ticket, String identifierKey) {
        Long consumed = redis.execute(CONSUME, List.of(key(ticket)), identifierKey);
        return consumed != null && consumed == 1L;
    }

    private static String key(String ticket) {
        try {
            byte[] digest = MessageDigest.getInstance("SHA-256").digest(ticket.getBytes(StandardCharsets.UTF_8));
            return PREFIX + HexFormat.of().formatHex(digest);
        } catch (NoSuchAlgorithmException e) {
            throw new IllegalStateException(e);
        }
    }
}
