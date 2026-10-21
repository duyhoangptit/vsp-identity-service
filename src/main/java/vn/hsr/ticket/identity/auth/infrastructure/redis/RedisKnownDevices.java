package vn.hsr.ticket.identity.auth.infrastructure.redis;

import java.nio.charset.StandardCharsets;
import java.security.MessageDigest;
import java.security.NoSuchAlgorithmException;
import java.time.Duration;
import java.util.HexFormat;
import java.util.UUID;
import org.springframework.data.redis.core.StringRedisTemplate;
import vn.hsr.ticket.identity.auth.domain.KnownDevicePort;

/** Một khoá {@code idn:dev:{uid}:{băm deviceRef}} cho mỗi thiết bị, TTL trượt theo lần đăng nhập. */
public class RedisKnownDevices implements KnownDevicePort {

    private final StringRedisTemplate redis;

    public RedisKnownDevices(StringRedisTemplate redis) {
        this.redis = redis;
    }

    @Override
    public boolean isKnown(UUID userId, String deviceRef) {
        return deviceRef != null && Boolean.TRUE.equals(redis.hasKey(key(userId, deviceRef)));
    }

    @Override
    public void remember(UUID userId, String deviceRef, Duration ttl) {
        if (deviceRef != null) {
            redis.opsForValue().set(key(userId, deviceRef), "1", ttl);
        }
    }

    private static String key(UUID userId, String deviceRef) {
        try {
            String digest = HexFormat.of().formatHex(
                    MessageDigest.getInstance("SHA-256").digest(deviceRef.getBytes(StandardCharsets.UTF_8)));
            return "idn:dev:" + userId + ":" + digest.substring(0, 32);
        } catch (NoSuchAlgorithmException e) {
            throw new IllegalStateException(e);
        }
    }
}
