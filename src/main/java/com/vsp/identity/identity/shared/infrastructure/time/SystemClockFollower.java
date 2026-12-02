package com.vsp.identity.shared.infrastructure.time;

import com.fasterxml.jackson.annotation.JsonIgnoreProperties;
import com.fasterxml.jackson.annotation.JsonProperty;
import java.time.Duration;
import java.time.Instant;
import java.util.Objects;
import java.util.concurrent.Executors;
import java.util.concurrent.ScheduledExecutorService;
import java.util.concurrent.TimeUnit;
import org.slf4j.Logger;
import org.slf4j.LoggerFactory;
import org.springframework.beans.factory.SmartInitializingSingleton;
import org.springframework.data.redis.connection.Message;
import org.springframework.data.redis.connection.MessageListener;
import org.springframework.data.redis.core.StringRedisTemplate;
import tools.jackson.databind.json.JsonMapper;

/**
 * Applies the VSP system clock published by vsp-catalog-service ({@code PUT/DELETE /api/v1/admin/system-clock}).
 * The Redis key is the truth (absent = real time); a topic message only triggers a re-read, and a periodic resync
 * catches up after a missed message or a Redis outage. Redis unavailable → the current time stays in effect.
 */
public final class SystemClockFollower implements MessageListener, SmartInitializingSingleton, AutoCloseable {

    private static final Logger log = LoggerFactory.getLogger(SystemClockFollower.class);
    private static final JsonMapper JSON = JsonMapper.builder().build();

    /** Contract of catalog's {@code ClockOverrideMessage} (JSON, snake_case). */
    @JsonIgnoreProperties(ignoreUnknown = true)
    record Published(
            @JsonProperty("mode") String mode,
            @JsonProperty("fixed_instant") String fixedInstant,
            @JsonProperty("offset") String offset,
            @JsonProperty("changed_by") String changedBy,
            @JsonProperty("changed_at") String changedAt) {}

    private final SystemClock clock;
    private final SystemClockProperties properties;
    private final StringRedisTemplate redis;
    private final ScheduledExecutorService resync;
    private volatile String applied;

    public SystemClockFollower(SystemClock clock, SystemClockProperties properties, StringRedisTemplate redis) {
        this.clock = clock;
        this.properties = properties;
        this.redis = redis;
        this.resync = Executors.newSingleThreadScheduledExecutor(
                Thread.ofPlatform().name("vsp-clock-resync").daemon().factory());
    }

    /**
     * Runs after every singleton is created and BEFORE lifecycle beans start (Quartz, Kafka listeners, @Scheduled):
     * loads the published state synchronously so nothing runs on real time while an override is active, then
     * re-reads it every {@code resync-interval}.
     */
    @Override
    public void afterSingletonsInstantiated() {
        resync();
        long every = properties.resyncInterval().toMillis();
        resync.scheduleWithFixedDelay(this::resync, every, every, TimeUnit.MILLISECONDS);
    }

    @Override
    public void onMessage(Message message, byte[] pattern) {
        resync();
    }

    /** Re-reads the Redis key and applies it. Never throws. */
    public void resync() {
        String raw;
        try {
            raw = redis.opsForValue().get(properties.redisKey());
        } catch (RuntimeException e) {
            log.warn("System clock state not loaded (Redis unavailable); keeping mode {}", clock.mode());
            return;
        }
        try {
            apply(raw);
        } catch (RuntimeException e) {
            log.warn("Ignoring invalid system clock state {}: {}", raw, e.toString());
        }
    }

    synchronized void apply(String raw) {
        if (Objects.equals(raw, applied)) {
            return;
        }
        Published o = raw == null ? null : JSON.readValue(raw, Published.class);
        ClockMode mode = o == null || o.mode() == null ? ClockMode.SYSTEM : ClockMode.valueOf(o.mode());
        switch (mode) {
            case SYSTEM -> clock.reset();
            case FIXED -> clock.setFixed(Instant.parse(Objects.requireNonNull(o.fixedInstant(), "fixed_instant")));
            case OFFSET -> clock.setOffset(Duration.parse(Objects.requireNonNull(o.offset(), "offset")));
        }
        applied = raw;
        if (mode == ClockMode.SYSTEM) {
            log.info("System clock back to real time");
        } else {
            log.warn("System clock override active (set by {}): {} -> now = {}", o.changedBy(), mode, clock.instant());
        }
    }

    @Override
    public void close() {
        resync.shutdownNow();
    }
}
