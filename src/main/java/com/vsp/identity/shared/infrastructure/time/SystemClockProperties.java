package com.vsp.identity.shared.infrastructure.time;

import java.time.Duration;
import org.springframework.boot.context.properties.ConfigurationProperties;

/**
 * {@code vsp.clock.*}. With {@code followEnabled} (non-production only) the service follows the VSP system clock owned
 * by vsp-catalog-service: Redis key {@code redisKey} (absent = real time) + topic {@code topic}, same Redis instance.
 */
@ConfigurationProperties("vsp.clock")
public record SystemClockProperties(boolean followEnabled, String redisKey, String topic, Duration resyncInterval) {

    public SystemClockProperties {
        redisKey = redisKey == null || redisKey.isBlank() ? "vsp:clock:override" : redisKey;
        topic = topic == null || topic.isBlank() ? "vsp:clock" : topic;
        resyncInterval = resyncInterval == null ? Duration.ofSeconds(60) : resyncInterval;
    }
}
