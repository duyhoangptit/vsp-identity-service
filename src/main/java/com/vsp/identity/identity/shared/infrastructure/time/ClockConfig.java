package com.vsp.identity.shared.infrastructure.time;

import io.micrometer.core.instrument.Gauge;
import io.micrometer.core.instrument.MeterRegistry;
import java.time.Clock;
import org.springframework.beans.factory.ObjectProvider;
import org.springframework.beans.factory.annotation.Qualifier;
import org.springframework.boot.autoconfigure.condition.ConditionalOnProperty;
import org.springframework.boot.context.properties.EnableConfigurationProperties;
import org.springframework.context.annotation.Bean;
import org.springframework.context.annotation.Configuration;
import org.springframework.core.env.Environment;
import org.springframework.core.env.Profiles;
import org.springframework.data.redis.connection.RedisConnectionFactory;
import org.springframework.data.redis.core.StringRedisTemplate;
import org.springframework.data.redis.listener.ChannelTopic;
import org.springframework.data.redis.listener.RedisMessageListenerContainer;

/**
 * Business clock ({@code businessClock}): real time, unless {@code vsp.clock.follow-enabled=true} (non-production), then
 * it follows the VSP system clock of vsp-catalog-service. Only business timestamps use it (erasure, policy approval,
 * customer-access audit). Tokens, OTP, sessions, SSO, rate limits, caches and ULIDs keep the primary real-time
 * {@code Clock} ({@code IdentityBeans#clock}): shifting them would break logins against browsers and authentik.
 */
@Configuration(proxyBeanMethods = false)
@EnableConfigurationProperties(SystemClockProperties.class)
class ClockConfig {

    @Bean
    SystemClock businessClock(ObjectProvider<MeterRegistry> meters) {
        SystemClock clock = new SystemClock(Clock.systemUTC());
        meters.ifAvailable(m -> Gauge.builder(
                        "vsp.clock.override.active", clock, c -> c.mode() == ClockMode.SYSTEM ? 0 : 1)
                .description("1 while the VSP system clock is overridden")
                .register(m));
        return clock;
    }

    @Configuration(proxyBeanMethods = false)
    @ConditionalOnProperty(name = "vsp.clock.follow-enabled", havingValue = "true")
    static class Follow {

        @Bean(destroyMethod = "close")
        SystemClockFollower systemClockFollower(
                @Qualifier("businessClock") SystemClock clock,
                SystemClockProperties properties,
                StringRedisTemplate redis,
                Environment env) {
            if (env.acceptsProfiles(Profiles.of("prod", "production"))) {
                throw new IllegalStateException("vsp.clock.follow-enabled must not be true in production");
            }
            return new SystemClockFollower(clock, properties, redis);
        }

        @Bean
        RedisMessageListenerContainer systemClockListener(
                RedisConnectionFactory connections, SystemClockFollower follower, SystemClockProperties properties) {
            RedisMessageListenerContainer container = new RedisMessageListenerContainer();
            container.setConnectionFactory(connections);
            container.addMessageListener(follower, new ChannelTopic(properties.topic()));
            return container;
        }

    }
}
