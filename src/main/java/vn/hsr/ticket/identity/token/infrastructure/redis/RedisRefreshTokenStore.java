package vn.hsr.ticket.identity.token.infrastructure.redis;

import java.time.Duration;
import java.util.List;
import java.util.Optional;
import org.springframework.core.io.ClassPathResource;
import org.springframework.data.redis.core.StringRedisTemplate;
import org.springframework.data.redis.core.script.DefaultRedisScript;
import tools.jackson.databind.json.JsonMapper;
import vn.hsr.ticket.identity.token.domain.RefreshData;
import vn.hsr.ticket.identity.token.domain.RefreshRotation;
import vn.hsr.ticket.identity.token.domain.RefreshTokenStorePort;

public class RedisRefreshTokenStore implements RefreshTokenStorePort {

    private static final String ACTIVE = "idn:rt:";
    private static final String USED = "idn:rtu:";
    private static final String GRACE = "idn:rtg:";

    private final StringRedisTemplate redis;
    private final JsonMapper json;
    @SuppressWarnings("rawtypes")
    private final DefaultRedisScript<List> rotateScript;

    @SuppressWarnings("rawtypes")
    public RedisRefreshTokenStore(StringRedisTemplate redis, JsonMapper json) {
        this.redis = redis;
        this.json = json;
        this.rotateScript = new DefaultRedisScript<>();
        this.rotateScript.setLocation(new ClassPathResource("lua/refresh_rotate.lua"));
        this.rotateScript.setResultType(List.class);
    }

    @Override
    public void create(String tokenHash, RefreshData data, Duration ttl) {
        redis.opsForValue().set(ACTIVE + tokenHash, json.writeValueAsString(data), ttl);
    }

    @Override
    @SuppressWarnings("unchecked")
    public RefreshRotation rotate(String presentedHash, String newHash, Duration ttl, Duration grace) {
        List<Object> result = (List<Object>) redis.execute(rotateScript,
                List.of(ACTIVE + presentedHash, USED + presentedHash, GRACE + presentedHash, ACTIVE + newHash),
                String.valueOf(ttl.toSeconds()), String.valueOf(grace.toSeconds()));
        if (result == null || result.isEmpty()) {
            return new RefreshRotation(RefreshRotation.Outcome.UNKNOWN, Optional.empty());
        }
        var outcome = RefreshRotation.Outcome.valueOf(String.valueOf(result.get(0)));
        Optional<RefreshData> data = result.size() > 1
                ? Optional.of(json.readValue(String.valueOf(result.get(1)), RefreshData.class))
                : Optional.empty();
        return new RefreshRotation(outcome, data);
    }

    @Override
    public Optional<RefreshData> find(String tokenHash) {
        String value = redis.opsForValue().get(ACTIVE + tokenHash);
        return value == null ? Optional.empty() : Optional.of(json.readValue(value, RefreshData.class));
    }

    @Override
    public void delete(String tokenHash) {
        redis.delete(ACTIVE + tokenHash);
    }
}
