package vn.hsr.ticket.identity.auth.infrastructure.redis;

import static org.assertj.core.api.Assertions.assertThat;
import static org.mockito.ArgumentMatchers.any;
import static org.mockito.ArgumentMatchers.anyString;
import static org.mockito.Mockito.doAnswer;
import static org.mockito.Mockito.mock;
import static org.mockito.Mockito.verify;
import static org.mockito.Mockito.when;

import java.time.Duration;
import java.util.HashMap;
import java.util.Map;
import java.util.UUID;
import org.junit.jupiter.api.Test;
import org.springframework.data.redis.core.HashOperations;
import org.springframework.data.redis.core.StringRedisTemplate;
import vn.hsr.ticket.identity.support.Fakes;

class RedisDeviceTrustStoreTest {

    private final StringRedisTemplate redis = mock(StringRedisTemplate.class);
    @SuppressWarnings("unchecked")
    private final HashOperations<String, Object, Object> hash = mock(HashOperations.class);
    private final Map<Object, Object> stored = new HashMap<>();
    private final Fakes.MutableClock clock = new Fakes.MutableClock();
    private final RedisDeviceTrustStore store = new RedisDeviceTrustStore(redis, clock);
    private final UUID user = UUID.randomUUID();

    RedisDeviceTrustStoreTest() {
        when(redis.opsForHash()).thenReturn(hash);
        when(hash.entries(anyString())).thenAnswer(i -> new HashMap<>(stored));
        when(hash.get(anyString(), any())).thenAnswer(i -> stored.get(i.getArgument(1)));
        doAnswer(i -> stored.put(i.getArgument(1), i.getArgument(2))).when(hash).put(anyString(), any(), any());
        when(hash.delete(anyString(), any())).thenAnswer(i -> stored.remove(i.getArgument(1)) == null ? 0L : 1L);
    }

    @Test
    void chi_luu_bam_va_token_het_han_thi_khong_con_tin_cay() {
        String token = store.issue(user, Duration.ofDays(180));

        assertThat(stored).hasSize(1).doesNotContainKey(token);
        assertThat(store.isTrusted(user, token)).isTrue();
        assertThat(store.isTrusted(user, token + "x")).isFalse();
        assertThat(store.isTrusted(user, null)).isFalse();
        verify(redis).expire("idn:devtrust:" + user, Duration.ofDays(180));

        clock.advance(Duration.ofDays(181));
        assertThat(store.isTrusted(user, token)).isFalse();
    }

    @Test
    void du_gioi_han_thi_bo_token_sap_het_han_nhat() {
        String oldest = store.issue(user, Duration.ofDays(180));
        for (int i = 1; i < RedisDeviceTrustStore.MAX_DEVICES; i++) {
            clock.advance(Duration.ofMinutes(1));
            store.issue(user, Duration.ofDays(180));
        }
        clock.advance(Duration.ofMinutes(1));
        String newest = store.issue(user, Duration.ofDays(180));

        assertThat(stored).hasSize(RedisDeviceTrustStore.MAX_DEVICES);
        assertThat(store.isTrusted(user, oldest)).isFalse();
        assertThat(store.isTrusted(user, newest)).isTrue();
    }
}
