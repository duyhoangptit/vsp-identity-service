package vn.hsr.ticket.identity.auth.infrastructure.redis;

import java.nio.charset.StandardCharsets;
import java.security.MessageDigest;
import java.security.NoSuchAlgorithmException;
import java.time.Duration;
import java.util.HexFormat;
import java.util.Map;
import java.util.Optional;
import java.util.UUID;
import org.springframework.data.redis.core.StringRedisTemplate;
import vn.hsr.ticket.identity.auth.domain.MfaChallengeStorePort;
import vn.hsr.ticket.identity.auth.domain.PendingMfa;

/** Khoá theo băm SHA-256 của token, không lưu token thô. */
public class RedisMfaChallengeStore implements MfaChallengeStorePort {

    private static final String PREFIX = "idn:mfa:";

    private final StringRedisTemplate redis;

    public RedisMfaChallengeStore(StringRedisTemplate redis) {
        this.redis = redis;
    }

    @Override
    public void put(String mfaToken, PendingMfa p, Duration ttl) {
        String key = key(mfaToken);
        redis.opsForHash().putAll(key, Map.of("uid", p.userId().toString(), "tenant", p.tenantCode(),
                "channel", nullToEmpty(p.channel()), "device", nullToEmpty(p.deviceRef()),
                "req", nullToEmpty(p.requestId()), "idkey", p.identifierKey()));
        redis.expire(key, ttl);
    }

    @Override
    public Optional<PendingMfa> get(String mfaToken) {
        Map<Object, Object> h = redis.opsForHash().entries(key(mfaToken));
        if (h.isEmpty()) {
            return Optional.empty();
        }
        return Optional.of(new PendingMfa(UUID.fromString((String) h.get("uid")), (String) h.get("tenant"),
                emptyToNull((String) h.get("channel")), emptyToNull((String) h.get("device")),
                emptyToNull((String) h.get("req")), (String) h.get("idkey")));
    }

    @Override
    public void delete(String mfaToken) {
        redis.delete(key(mfaToken));
    }

    private static String nullToEmpty(String s) {
        return s == null ? "" : s;
    }

    private static String emptyToNull(String s) {
        return s == null || s.isEmpty() ? null : s;
    }

    private static String key(String token) {
        try {
            return PREFIX + HexFormat.of().formatHex(
                    MessageDigest.getInstance("SHA-256").digest(token.getBytes(StandardCharsets.UTF_8)));
        } catch (NoSuchAlgorithmException e) {
            throw new IllegalStateException(e);
        }
    }
}
