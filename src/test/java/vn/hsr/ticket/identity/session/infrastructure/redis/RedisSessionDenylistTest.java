package vn.hsr.ticket.identity.session.infrastructure.redis;

import static org.assertj.core.api.Assertions.assertThat;
import static org.mockito.ArgumentMatchers.any;
import static org.mockito.ArgumentMatchers.anyString;
import static org.mockito.Mockito.mock;
import static org.mockito.Mockito.never;
import static org.mockito.Mockito.verify;
import static org.mockito.Mockito.when;

import java.time.Duration;
import java.time.Instant;
import java.util.UUID;
import org.junit.jupiter.api.Test;
import org.springframework.data.redis.core.StringRedisTemplate;
import org.springframework.data.redis.core.ValueOperations;

class RedisSessionDenylistTest {

    @SuppressWarnings("unchecked")
    private final ValueOperations<String, String> ops = mock(ValueOperations.class);
    private final StringRedisTemplate redis = mock(StringRedisTemplate.class);
    private final RedisSessionDenylist denylist = new RedisSessionDenylist(redis);
    private final UUID uid = UUID.randomUUID();

    RedisSessionDenylistTest() {
        when(redis.opsForValue()).thenReturn(ops);
    }

    @Test
    void deny_user_ghi_khoa_idn_deny_uid_voi_epoch_giay_va_ttl() {
        when(ops.get("idn:deny:uid:" + uid)).thenReturn(null);
        denylist.denyUser(uid, Instant.ofEpochSecond(1_800_000_000L), Duration.ofMinutes(15));
        verify(ops).set("idn:deny:uid:" + uid, "1800000000", Duration.ofMinutes(15));
    }

    @Test
    void moc_uid_chi_tien_len() {
        when(ops.get("idn:deny:uid:" + uid)).thenReturn("1800000500");
        denylist.denyUser(uid, Instant.ofEpochSecond(1_800_000_000L), Duration.ofMinutes(15));
        verify(ops, never()).set(anyString(), anyString(), any(Duration.class));
    }

    @Test
    void user_denied_since_doc_lai_moc() {
        when(ops.get("idn:deny:uid:" + uid)).thenReturn("1800000000");
        assertThat(denylist.userDeniedSince(uid)).contains(Instant.ofEpochSecond(1_800_000_000L));
        when(ops.get("idn:deny:uid:" + uid)).thenReturn(null);
        assertThat(denylist.userDeniedSince(uid)).isEmpty();
    }
}
