package vn.hsr.ticket.identity.device.infrastructure.redis;

import java.nio.charset.StandardCharsets;
import java.security.MessageDigest;
import java.security.NoSuchAlgorithmException;
import java.time.Duration;
import java.util.HexFormat;
import java.util.Optional;
import java.util.UUID;
import org.springframework.data.redis.core.StringRedisTemplate;
import vn.hsr.ticket.identity.device.domain.DeviceChallenge;
import vn.hsr.ticket.identity.device.domain.DeviceChallengeStorePort;
import vn.hsr.ticket.identity.device.domain.DeviceKeyMessage;

/**
 * {@code idn:chal:{sha256 hex(challengeId)}}: chỉ lưu băm của id. Giá trị là
 * {@code purpose|userId|sessionId|credentialId|nonce} (trường không có thì để chuỗi rỗng), lấy và xoá nguyên tử.
 */
public class RedisDeviceChallengeStore implements DeviceChallengeStorePort {

    private final StringRedisTemplate redis;

    public RedisDeviceChallengeStore(StringRedisTemplate redis) {
        this.redis = redis;
    }

    @Override
    public void put(String challengeId, DeviceChallenge c, Duration ttl) {
        String value = String.join("|", c.purpose().name(), c.userId() == null ? "" : c.userId().toString(),
                c.sessionId() == null ? "" : c.sessionId().toString(), c.credentialId() == null ? "" : c.credentialId(),
                c.nonce());
        redis.opsForValue().set(key(challengeId), value, ttl);
    }

    @Override
    public Optional<DeviceChallenge> take(String challengeId) {
        String raw = redis.opsForValue().getAndDelete(key(challengeId));
        if (raw == null) {
            return Optional.empty();
        }
        String[] p = raw.split("\\|", -1);
        if (p.length != 5) {
            return Optional.empty();
        }
        try {
            return Optional.of(new DeviceChallenge(DeviceKeyMessage.Purpose.valueOf(p[0]), uuid(p[1]), uuid(p[2]),
                    p[3].isEmpty() ? null : p[3], p[4]));
        } catch (IllegalArgumentException e) {
            return Optional.empty();
        }
    }

    private static UUID uuid(String s) {
        return s.isEmpty() ? null : UUID.fromString(s);
    }

    private static String key(String challengeId) {
        try {
            byte[] digest = MessageDigest.getInstance("SHA-256").digest(challengeId.getBytes(StandardCharsets.UTF_8));
            return "idn:chal:" + HexFormat.of().formatHex(digest);
        } catch (NoSuchAlgorithmException e) {
            throw new IllegalStateException(e);
        }
    }
}
