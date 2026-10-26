package vn.hsr.ticket.identity.auth.infrastructure.redis;

import java.nio.charset.StandardCharsets;
import java.security.MessageDigest;
import java.security.NoSuchAlgorithmException;
import java.time.Duration;
import java.util.HexFormat;
import java.util.Optional;
import org.springframework.data.redis.core.StringRedisTemplate;
import vn.hsr.ticket.identity.auth.domain.SocialFlowStorePort;
import vn.hsr.ticket.identity.auth.domain.SocialIdentity;

/**
 * {@code idn:socialnonce:{sha256}} và {@code idn:socialticket:{sha256}}: chỉ lưu băm của nonce/vé. Vé chứa
 * {@code provider|issuer|subject|emailVerified|email} (email có thể rỗng), hết hạn sau TTL.
 */
public class RedisSocialFlowStore implements SocialFlowStorePort {

    private final StringRedisTemplate redis;

    public RedisSocialFlowStore(StringRedisTemplate redis) {
        this.redis = redis;
    }

    @Override
    public void putNonce(String nonce, Duration ttl) {
        redis.opsForValue().set(key("socialnonce", nonce), "1", ttl);
    }

    @Override
    public boolean takeNonce(String nonce) {
        return redis.opsForValue().getAndDelete(key("socialnonce", nonce)) != null;
    }

    @Override
    public void putTicket(String ticket, SocialIdentity identity, Duration ttl) {
        String value = String.join("|", identity.provider(), identity.issuer(), identity.subject(),
                Boolean.toString(identity.emailVerified()), identity.email() == null ? "" : identity.email());
        redis.opsForValue().set(key("socialticket", ticket), value, ttl);
    }

    @Override
    public Optional<SocialIdentity> peekTicket(String ticket) {
        return parse(redis.opsForValue().get(key("socialticket", ticket)));
    }

    @Override
    public Optional<SocialIdentity> takeTicket(String ticket) {
        return parse(redis.opsForValue().getAndDelete(key("socialticket", ticket)));
    }

    private static Optional<SocialIdentity> parse(String raw) {
        if (raw == null) {
            return Optional.empty();
        }
        String[] p = raw.split("\\|", 5);
        if (p.length != 5) {
            return Optional.empty();
        }
        return Optional.of(new SocialIdentity(p[0], p[1], p[2], p[4].isEmpty() ? null : p[4],
                Boolean.parseBoolean(p[3])));
    }

    private static String key(String kind, String value) {
        try {
            byte[] digest = MessageDigest.getInstance("SHA-256").digest(value.getBytes(StandardCharsets.UTF_8));
            return "idn:" + kind + ":" + HexFormat.of().formatHex(digest);
        } catch (NoSuchAlgorithmException e) {
            throw new IllegalStateException(e);
        }
    }
}
