package vn.hsr.ticket.identity.device.infrastructure.redis;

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
import org.springframework.data.redis.core.StringRedisTemplate;
import org.springframework.data.redis.core.ValueOperations;
import vn.hsr.ticket.identity.device.domain.DeviceChallenge;
import vn.hsr.ticket.identity.device.domain.DeviceKeyMessage;

class RedisDeviceChallengeStoreTest {

    private final StringRedisTemplate redis = mock(StringRedisTemplate.class);
    @SuppressWarnings("unchecked")
    private final ValueOperations<String, String> values = mock(ValueOperations.class);
    private final Map<String, String> stored = new HashMap<>();
    private final RedisDeviceChallengeStore store = new RedisDeviceChallengeStore(redis);

    RedisDeviceChallengeStoreTest() {
        when(redis.opsForValue()).thenReturn(values);
        doAnswer(i -> stored.put(i.getArgument(0), i.getArgument(1))).when(values)
                .set(anyString(), anyString(), any(Duration.class));
        when(values.getAndDelete(anyString())).thenAnswer(i -> stored.remove(i.<String>getArgument(0)));
    }

    @Test
    void challenge_luu_bam_va_dung_mot_lan() {
        var register = new DeviceChallenge(DeviceKeyMessage.Purpose.REGISTER, UUID.randomUUID(), UUID.randomUUID(),
                null, "nonce-1");
        store.put("chal-1", register, Duration.ofMinutes(2));

        assertThat(stored.keySet()).singleElement().satisfies(k -> assertThat(k).startsWith("idn:chal:")
                .doesNotContain("chal-1"));
        verify(values).set(anyString(), anyString(), org.mockito.ArgumentMatchers.eq(Duration.ofMinutes(2)));
        assertThat(store.take("chal-1")).contains(register);
        assertThat(store.take("chal-1")).isEmpty();

        var login = new DeviceChallenge(DeviceKeyMessage.Purpose.LOGIN, null, null, "cred-1", "nonce-2");
        store.put("chal-2", login, Duration.ofMinutes(2));
        assertThat(store.take("chal-2")).contains(login);
    }

    @Test
    void gia_tri_hong_tra_rong() {
        stored.put("idn:chal:" + "x", "khong-phai-dinh-dang");
        when(values.getAndDelete(anyString())).thenReturn("NOPE|not-a-uuid|||n");
        assertThat(store.take("chal-3")).isEmpty();
        when(values.getAndDelete(anyString())).thenReturn("hong");
        assertThat(store.take("chal-3")).isEmpty();
    }
}
