package vn.hsr.ticket.identity.auth.infrastructure.redis;

import java.nio.charset.StandardCharsets;
import java.security.MessageDigest;
import java.security.NoSuchAlgorithmException;
import java.security.SecureRandom;
import java.time.Clock;
import java.time.Duration;
import java.util.ArrayList;
import java.util.Base64;
import java.util.HexFormat;
import java.util.List;
import java.util.Map;
import java.util.UUID;
import org.springframework.data.redis.core.StringRedisTemplate;
import vn.hsr.ticket.identity.auth.domain.DeviceTrustPort;

/**
 * Một hash {@code idn:devtrust:{uid}} cho mỗi người dùng: field là SHA-256 của token, giá trị là hạn (epoch giây).
 * Gom theo người dùng để {@link #revokeAll} chỉ cần một lệnh DEL. Giữ tối đa {@link #MAX_DEVICES} token, đủ chỗ thì
 * bỏ token sắp hết hạn nhất.
 */
public class RedisDeviceTrustStore implements DeviceTrustPort {

    static final int MAX_DEVICES = 10;

    private final StringRedisTemplate redis;
    private final Clock clock;
    private final SecureRandom random = new SecureRandom();

    public RedisDeviceTrustStore(StringRedisTemplate redis, Clock clock) {
        this.redis = redis;
        this.clock = clock;
    }

    @Override
    public String issue(UUID userId, Duration ttl) {
        byte[] bytes = new byte[32];
        random.nextBytes(bytes);
        String token = Base64.getUrlEncoder().withoutPadding().encodeToString(bytes);
        String key = key(userId);
        long now = clock.instant().getEpochSecond();
        // Bỏ token hết hạn, và nếu đã đủ MAX_DEVICES thì bỏ token sắp hết hạn nhất để chừa chỗ cho token mới.
        List<Map.Entry<Object, Long>> live = new ArrayList<>();
        redis.opsForHash().entries(key).forEach((field, expiry) -> {
            long expiresAt = Long.parseLong((String) expiry);
            if (expiresAt <= now) {
                redis.opsForHash().delete(key, field);
            } else {
                live.add(Map.entry(field, expiresAt));
            }
        });
        live.sort(Map.Entry.comparingByValue());
        for (int i = 0; i <= live.size() - MAX_DEVICES; i++) {
            redis.opsForHash().delete(key, live.get(i).getKey());
        }
        redis.opsForHash().put(key, digest(token), Long.toString(now + ttl.toSeconds()));
        redis.expire(key, ttl);
        return token;
    }

    @Override
    public boolean isTrusted(UUID userId, String token) {
        if (token == null || token.isBlank()) {
            return false;
        }
        Object expiry = redis.opsForHash().get(key(userId), digest(token));
        return expiry != null && Long.parseLong((String) expiry) > clock.instant().getEpochSecond();
    }

    @Override
    public void revokeAll(UUID userId) {
        redis.delete(key(userId));
    }

    private static String key(UUID userId) {
        return "idn:devtrust:" + userId;
    }

    private static String digest(String token) {
        try {
            return HexFormat.of().formatHex(
                    MessageDigest.getInstance("SHA-256").digest(token.getBytes(StandardCharsets.UTF_8)));
        } catch (NoSuchAlgorithmException e) {
            throw new IllegalStateException(e);
        }
    }
}
