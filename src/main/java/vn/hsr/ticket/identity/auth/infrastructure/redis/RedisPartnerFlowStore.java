package vn.hsr.ticket.identity.auth.infrastructure.redis;

import java.nio.charset.StandardCharsets;
import java.security.MessageDigest;
import java.security.NoSuchAlgorithmException;
import java.time.Duration;
import java.util.HexFormat;
import java.util.Optional;
import org.springframework.data.redis.core.StringRedisTemplate;
import vn.hsr.ticket.identity.auth.domain.PartnerFlowStorePort;

/** {@code idn:pstate:{sha256}} (nonce|verifier|kênh) và {@code idn:pticket:{sha256}} (kênh|issuer|subject|SĐT). */
public class RedisPartnerFlowStore implements PartnerFlowStorePort {

    private final StringRedisTemplate redis;

    public RedisPartnerFlowStore(StringRedisTemplate redis) {
        this.redis = redis;
    }

    @Override
    public void putState(String state, PartnerState value, Duration ttl) {
        redis.opsForValue().set(key("pstate", state),
                String.join("|", value.nonce(), value.codeVerifier(), value.channel()), ttl);
    }

    @Override
    public Optional<PartnerState> takeState(String state) {
        String raw = redis.opsForValue().getAndDelete(key("pstate", state));
        String[] p = raw == null ? new String[0] : raw.split("\\|", 3);
        return p.length == 3 ? Optional.of(new PartnerState(p[0], p[1], p[2])) : Optional.empty();
    }

    @Override
    public void putTicket(String ticket, PartnerIdentity identity, Duration ttl) {
        redis.opsForValue().set(key("pticket", ticket),
                String.join("|", identity.channel(), identity.issuer(), identity.subject(), identity.phone()), ttl);
    }

    @Override
    public Optional<PartnerIdentity> takeTicket(String ticket) {
        String raw = redis.opsForValue().getAndDelete(key("pticket", ticket));
        String[] p = raw == null ? new String[0] : raw.split("\\|", 4);
        return p.length == 4 ? Optional.of(new PartnerIdentity(p[0], p[1], p[2], p[3])) : Optional.empty();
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
