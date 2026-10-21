package vn.hsr.ticket.identity.auth.infrastructure.redis;

import static org.assertj.core.api.Assertions.assertThat;
import static org.mockito.ArgumentMatchers.any;
import static org.mockito.ArgumentMatchers.anyList;
import static org.mockito.ArgumentMatchers.eq;
import static org.mockito.ArgumentMatchers.startsWith;
import static org.mockito.Mockito.mock;
import static org.mockito.Mockito.verify;
import static org.mockito.Mockito.when;

import java.time.Duration;
import org.junit.jupiter.api.Test;
import org.springframework.data.redis.core.StringRedisTemplate;
import org.springframework.data.redis.core.ValueOperations;
import org.springframework.data.redis.core.script.RedisScript;

class RedisRegistrationTicketStoreTest {

    @SuppressWarnings("unchecked")
    private final ValueOperations<String, String> ops = mock(ValueOperations.class);
    private final StringRedisTemplate redis = mock(StringRedisTemplate.class);
    private final RedisRegistrationTicketStore store = new RedisRegistrationTicketStore(redis);

    @Test
    void luu_bam_cua_ve_chu_khong_luu_ve_tho() {
        when(redis.opsForValue()).thenReturn(ops);
        store.store("raw-ticket", "id-key", Duration.ofMinutes(10));
        verify(ops).set(startsWith("idn:regticket:"), eq("id-key"), eq(Duration.ofMinutes(10)));
        org.mockito.ArgumentCaptor<String> key = org.mockito.ArgumentCaptor.forClass(String.class);
        verify(ops).set(key.capture(), eq("id-key"), eq(Duration.ofMinutes(10)));
        assertThat(key.getValue()).doesNotContain("raw-ticket").hasSize("idn:regticket:".length() + 64);
    }

    @Test
    void tieu_thu_ve_dung_script_so_khop_dinh_danh() {
        when(redis.execute(any(RedisScript.class), anyList(), eq("id-key"))).thenReturn(1L, 0L);
        assertThat(store.consume("raw-ticket", "id-key")).isTrue();
        assertThat(store.consume("raw-ticket", "id-key")).isFalse();
    }
}
