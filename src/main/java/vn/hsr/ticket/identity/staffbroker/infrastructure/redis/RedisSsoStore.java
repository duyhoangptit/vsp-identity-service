package vn.hsr.ticket.identity.staffbroker.infrastructure.redis;

import java.nio.charset.StandardCharsets;
import java.security.MessageDigest;
import java.security.NoSuchAlgorithmException;
import java.time.Duration;
import java.util.HexFormat;
import java.util.Optional;
import java.util.UUID;
import org.springframework.data.redis.core.StringRedisTemplate;
import vn.hsr.ticket.identity.staffbroker.domain.SsoState;
import vn.hsr.ticket.identity.staffbroker.domain.SsoStorePort;

/** Khoá theo băm SHA-256; đọc là xoá nguyên tử (GETDEL) nên mỗi state/mã chỉ dùng được một lần. */
public class RedisSsoStore implements SsoStorePort {

    private final StringRedisTemplate redis;

    public RedisSsoStore(StringRedisTemplate redis) {
        this.redis = redis;
    }

    @Override
    public void putState(String state, SsoState value, Duration ttl) {
        String stepUp = value.stepUp()
                ? "|" + value.stepUpSessionId() + "|" + value.stepUpUserId() + "|" + value.startedAt().getEpochSecond()
                : "";
        redis.opsForValue().set(key("oidc", state),
                value.nonce() + "|" + value.codeVerifier() + "|" + value.channel() + stepUp, ttl);
    }

    @Override
    public Optional<SsoState> takeState(String state) {
        String raw = redis.opsForValue().getAndDelete(key("oidc", state));
        if (raw == null) {
            return Optional.empty();
        }
        String[] p = raw.split("\\|", 6);
        if (p.length == 3) {
            return Optional.of(new SsoState(p[0], p[1], p[2]));
        }
        if (p.length == 6) {
            return Optional.of(new SsoState(p[0], p[1], p[2], UUID.fromString(p[3]), UUID.fromString(p[4]),
                    java.time.Instant.ofEpochSecond(Long.parseLong(p[5]))));
        }
        return Optional.empty();
    }

    @Override
    public void putCode(String code, UUID sessionId, Duration ttl) {
        redis.opsForValue().set(key("ssocode", code), sessionId.toString(), ttl);
    }

    @Override
    public Optional<UUID> takeCode(String code) {
        String raw = redis.opsForValue().getAndDelete(key("ssocode", code));
        return raw == null ? Optional.empty() : Optional.of(UUID.fromString(raw));
    }

    private static String key(String kind, String value) {
        try {
            return "idn:" + kind + ":" + HexFormat.of().formatHex(
                    MessageDigest.getInstance("SHA-256").digest(value.getBytes(StandardCharsets.UTF_8)));
        } catch (NoSuchAlgorithmException e) {
            throw new IllegalStateException(e);
        }
    }
}
