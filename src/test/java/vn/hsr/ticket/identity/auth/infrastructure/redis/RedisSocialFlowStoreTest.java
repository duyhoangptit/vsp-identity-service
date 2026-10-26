package vn.hsr.ticket.identity.auth.infrastructure.redis;

import static org.assertj.core.api.Assertions.assertThat;
import static org.mockito.ArgumentMatchers.any;
import static org.mockito.ArgumentMatchers.anyString;
import static org.mockito.Mockito.doAnswer;
import static org.mockito.Mockito.mock;
import static org.mockito.Mockito.when;

import java.time.Duration;
import java.util.HashMap;
import java.util.Map;
import org.junit.jupiter.api.Test;
import org.springframework.data.redis.core.StringRedisTemplate;
import org.springframework.data.redis.core.ValueOperations;
import vn.hsr.ticket.identity.auth.domain.SocialIdentity;

class RedisSocialFlowStoreTest {

    private final StringRedisTemplate redis = mock(StringRedisTemplate.class);
    @SuppressWarnings("unchecked")
    private final ValueOperations<String, String> values = mock(ValueOperations.class);
    private final Map<String, String> stored = new HashMap<>();
    private final RedisSocialFlowStore store = new RedisSocialFlowStore(redis);

    RedisSocialFlowStoreTest() {
        when(redis.opsForValue()).thenReturn(values);
        doAnswer(i -> stored.put(i.getArgument(0), i.getArgument(1))).when(values)
                .set(anyString(), anyString(), any(Duration.class));
        when(values.get(anyString())).thenAnswer(i -> stored.get(i.<String>getArgument(0)));
        when(values.getAndDelete(anyString())).thenAnswer(i -> stored.remove(i.<String>getArgument(0)));
    }

    @Test
    void nonce_luu_bam_va_dung_mot_lan() {
        store.putNonce("n-1", Duration.ofMinutes(5));

        assertThat(stored.keySet()).singleElement().satisfies(k -> assertThat(k).startsWith("idn:socialnonce:")
                .doesNotContain("n-1"));
        assertThat(store.takeNonce("n-1")).isTrue();
        assertThat(store.takeNonce("n-1")).isFalse();
    }

    @Test
    void ve_giu_nguyen_danh_tinh_ke_ca_khi_khong_co_email_va_chi_lay_mot_lan() {
        var identity = new SocialIdentity("APPLE", "https://appleid.apple.com", "001.abc", null, false);
        store.putTicket("t-1", identity, Duration.ofMinutes(10));

        assertThat(store.peekTicket("t-1")).contains(identity);
        assertThat(store.takeTicket("t-1")).contains(identity);
        assertThat(store.takeTicket("t-1")).isEmpty();
        assertThat(stored).isEmpty();
    }
}
