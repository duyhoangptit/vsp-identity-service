package vn.hsr.ticket.identity.mfa.infrastructure.redis;

import static org.assertj.core.api.Assertions.assertThat;
import static org.mockito.ArgumentMatchers.any;
import static org.mockito.ArgumentMatchers.eq;
import static org.mockito.Mockito.mock;
import static org.mockito.Mockito.when;

import java.time.Duration;
import java.util.Base64;
import java.util.List;
import org.junit.jupiter.api.Test;
import org.springframework.data.redis.core.StringRedisTemplate;
import org.springframework.data.redis.core.script.RedisScript;
import vn.hsr.ticket.identity.mfa.api.OtpPurpose;

class RedisOtpStoreTest {

    private final StringRedisTemplate redis = mock(StringRedisTemplate.class);
    private final RedisOtpStore store = new RedisOtpStore(redis);

    @Test
    void dem_so_lan_sai_dung_script_nguyen_tu_voi_ttl_theo_giay() {
        when(redis.execute(any(RedisScript.class), eq(List.of("idn:otp:fail:LOGIN:k")), eq("1800"))).thenReturn(2L);
        assertThat(store.incrementFailures("k", OtpPurpose.LOGIN, Duration.ofMinutes(30))).isEqualTo(2);
    }

    @Test
    void tieu_thu_otp_gui_khoa_ban_ghi_khoa_khoa_va_hash_base64() {
        byte[] hash = {1, 2, 3};
        String b64 = Base64.getEncoder().encodeToString(hash);
        when(redis.execute(any(RedisScript.class),
                eq(List.of("idn:otp:rec:LOGIN:k", "idn:otp:lock:LOGIN:k")), eq(b64))).thenReturn(1L, 0L);
        assertThat(store.consumeIfMatches("k", OtpPurpose.LOGIN, hash)).isTrue();
        assertThat(store.consumeIfMatches("k", OtpPurpose.LOGIN, hash)).isFalse();
    }
}
