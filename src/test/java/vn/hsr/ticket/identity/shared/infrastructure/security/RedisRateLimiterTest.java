package vn.hsr.ticket.identity.shared.infrastructure.security;

import static org.assertj.core.api.Assertions.assertThat;
import static org.mockito.ArgumentMatchers.any;
import static org.mockito.ArgumentMatchers.anyList;
import static org.mockito.ArgumentMatchers.eq;
import static org.mockito.Mockito.mock;
import static org.mockito.Mockito.when;

import java.time.Duration;
import java.util.List;
import org.junit.jupiter.api.Test;
import org.springframework.data.redis.RedisConnectionFailureException;
import org.springframework.data.redis.core.StringRedisTemplate;
import org.springframework.data.redis.core.script.RedisScript;
import vn.hsr.ticket.identity.support.Fakes;

class RedisRateLimiterTest {

    private final StringRedisTemplate redis = mock(StringRedisTemplate.class);
    private final Fakes.MutableClock clock = new Fakes.MutableClock();
    private final RedisRateLimiter limiter = new RedisRateLimiter(redis, clock, 1, 1000);

    private void redisReturns(Long first, Long... rest) {
        when(redis.execute(any(RedisScript.class), eq(List.of("idn:rl:k")), eq("3600"))).thenReturn(first, rest);
    }

    private void redisFails() {
        when(redis.execute(any(RedisScript.class), anyList(), any(Object.class)))
                .thenThrow(new RedisConnectionFailureException("down"));
    }

    @Test
    void redis_binh_thuong_dung_bo_dem_redis() {
        redisReturns(1L, 2L, 3L);
        assertThat(limiter.tryAcquire("k", 2, Duration.ofHours(1))).isTrue();
        assertThat(limiter.tryAcquire("k", 2, Duration.ofHours(1))).isTrue();
        assertThat(limiter.tryAcquire("k", 2, Duration.ofHours(1))).isFalse();
    }

    @Test
    void redis_loi_chuyen_sang_gioi_han_cuc_bo_chat_hon_mot_nua() {
        redisFails();
        assertThat(limiter.tryAcquire("k", 4, Duration.ofHours(1))).isTrue();
        assertThat(limiter.tryAcquire("k", 4, Duration.ofHours(1))).isTrue();
        assertThat(limiter.tryAcquire("k", 4, Duration.ofHours(1))).isFalse();
    }

    @Test
    void gioi_han_cuc_bo_het_han_theo_cua_so() {
        redisFails();
        limiter.tryAcquire("k", 2, Duration.ofMinutes(10));
        assertThat(limiter.tryAcquire("k", 2, Duration.ofMinutes(10))).isFalse();
        clock.advance(Duration.ofMinutes(11));
        assertThat(limiter.tryAcquire("k", 2, Duration.ofMinutes(10))).isTrue();
    }

    @Test
    void nhieu_instance_thi_moi_instance_giu_phan_nho_hon_de_tong_van_chat_hon_redis() {
        var limiter = new RedisRateLimiter(redis, clock, 3, 1000);
        redisFails();
        // 12 / (3 instance * 2) = 2 lượt mỗi instance, tổng 6 < 12
        assertThat(limiter.tryAcquire("k", 12, Duration.ofHours(1))).isTrue();
        assertThat(limiter.tryAcquire("k", 12, Duration.ofHours(1))).isTrue();
        assertThat(limiter.tryAcquire("k", 12, Duration.ofHours(1))).isFalse();
    }

    @Test
    void bo_nho_cuc_bo_co_tran_khoa_moi_bi_tu_choi_khi_day_con_khoa_cu_van_dem() {
        var limiter = new RedisRateLimiter(redis, clock, 1, 2);
        redisFails();
        assertThat(limiter.tryAcquire("a", 10, Duration.ofHours(1))).isTrue();
        assertThat(limiter.tryAcquire("b", 10, Duration.ofHours(1))).isTrue();
        assertThat(limiter.tryAcquire("c", 10, Duration.ofHours(1))).isFalse();
        assertThat(limiter.tryAcquire("a", 10, Duration.ofHours(1))).isTrue();
    }

    @Test
    void khoa_het_han_nhuong_cho_khoa_moi_khi_bo_nho_day() {
        var limiter = new RedisRateLimiter(redis, clock, 1, 1);
        redisFails();
        assertThat(limiter.tryAcquire("a", 10, Duration.ofMinutes(10))).isTrue();
        clock.advance(Duration.ofMinutes(11));
        assertThat(limiter.tryAcquire("b", 10, Duration.ofMinutes(10))).isTrue();
    }
}
