package com.vsp.identity.shared.infrastructure.time;

import static org.assertj.core.api.Assertions.assertThat;
import static org.mockito.Mockito.mock;
import static org.mockito.Mockito.when;

import java.time.Clock;
import java.time.Duration;
import java.time.Instant;
import java.time.ZoneOffset;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;
import org.springframework.data.redis.RedisConnectionFailureException;
import org.springframework.data.redis.core.StringRedisTemplate;
import org.springframework.data.redis.core.ValueOperations;

class SystemClockFollowerTest {

    private static final Instant REAL = Instant.parse("2026-12-02T03:00:00Z");
    private static final String KEY = "vsp:clock:override";

    private final SystemClock clock = new SystemClock(Clock.fixed(REAL, ZoneOffset.UTC));
    private final StringRedisTemplate redis = mock(StringRedisTemplate.class);

    @SuppressWarnings("unchecked")
    private final ValueOperations<String, String> values = mock(ValueOperations.class);

    private SystemClockFollower follower;

    @BeforeEach
    void setUp() {
        when(redis.opsForValue()).thenReturn(values);
        follower = new SystemClockFollower(clock, new SystemClockProperties(true, null, null, null), redis);
    }

    private void stored(String json) {
        when(values.get(KEY)).thenReturn(json);
        follower.resync();
    }

    @Test
    void followsOffsetPublishedByCatalog() {
        stored(
                "{\"mode\":\"OFFSET\",\"offset\":\"PT24H\",\"changed_by\":\"admin\",\"changed_at\":\"2026-12-02T02:00:00Z\"}");
        assertThat(clock.mode()).isEqualTo(ClockMode.OFFSET);
        assertThat(clock.instant()).isEqualTo(REAL.plus(Duration.ofHours(24)));
        assertThat(clock.realInstant()).isEqualTo(REAL);
    }

    @Test
    void followsFixed() {
        stored("{\"mode\":\"FIXED\",\"fixed_instant\":\"2027-12-31T16:00:00Z\",\"offset\":null}");
        assertThat(clock.instant()).isEqualTo(Instant.parse("2027-12-31T16:00:00Z"));
    }

    @Test
    void absentKeyMeansRealTime() {
        stored("{\"mode\":\"OFFSET\",\"offset\":\"P30D\"}");
        stored(null);
        assertThat(clock.mode()).isEqualTo(ClockMode.SYSTEM);
        assertThat(clock.instant()).isEqualTo(REAL);
    }

    @Test
    void invalidStateKeepsCurrentTime() {
        stored("{\"mode\":\"OFFSET\",\"offset\":\"P1D\"}");
        stored("{\"mode\":\"OFFSET\",\"offset\":\"tomorrow\"}");
        stored("not json");
        assertThat(clock.instant()).isEqualTo(REAL.plus(Duration.ofDays(1)));
    }

    @Test
    void redisOutageKeepsCurrentTime() {
        stored("{\"mode\":\"OFFSET\",\"offset\":\"-PT2H\"}");
        when(values.get(KEY)).thenThrow(new RedisConnectionFailureException("down"));
        follower.resync();
        assertThat(clock.instant()).isEqualTo(REAL.minus(Duration.ofHours(2)));
    }

    @Test
    void topicMessageTriggersReRead() {
        when(values.get(KEY)).thenReturn("{\"mode\":\"FIXED\",\"fixed_instant\":\"2030-01-01T00:00:00Z\"}");
        follower.onMessage(null, null);
        assertThat(clock.instant()).isEqualTo(Instant.parse("2030-01-01T00:00:00Z"));
    }

    @Test
    void zonedViewFollowsOverride() {
        clock.setOffset(Duration.ofDays(1));
        assertThat(clock.withZone(ZoneOffset.ofHours(7)).instant()).isEqualTo(REAL.plus(Duration.ofDays(1)));
    }

    @Test
    void loadsStateSynchronouslyBeforeLifecycleBeansStart() {
        when(values.get(KEY)).thenReturn("{\"mode\":\"OFFSET\",\"offset\":\"P2D\"}");
        follower.afterSingletonsInstantiated();
        try {
            assertThat(clock.instant()).isEqualTo(REAL.plus(Duration.ofDays(2)));
        } finally {
            follower.close();
        }
    }
}
