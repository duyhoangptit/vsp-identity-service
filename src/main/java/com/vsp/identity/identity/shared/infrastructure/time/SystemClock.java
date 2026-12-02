package com.vsp.identity.shared.infrastructure.time;

import java.time.Clock;
import java.time.Duration;
import java.time.Instant;
import java.time.ZoneId;
import java.time.ZoneOffset;
import java.util.Objects;
import java.util.concurrent.atomic.AtomicReference;

/**
 * The application time source (UTC). Real time unless it follows a VSP system clock override published by
 * vsp-catalog-service (see {@link SystemClockFollower}); switching is one atomic reference swap.
 */
public final class SystemClock extends Clock {

    private record State(ClockMode mode, Instant fixed, Duration offset) {}

    private static final State SYSTEM = new State(ClockMode.SYSTEM, null, Duration.ZERO);

    private final Clock base;
    private final AtomicReference<State> state = new AtomicReference<>(SYSTEM);

    public SystemClock(Clock base) {
        this.base = Objects.requireNonNull(base).withZone(ZoneOffset.UTC);
    }

    @Override
    public ZoneId getZone() {
        return ZoneOffset.UTC;
    }

    /** A view in another zone that still follows this clock's overrides. */
    @Override
    public Clock withZone(ZoneId zone) {
        SystemClock self = this;
        return new Clock() {
            @Override
            public ZoneId getZone() {
                return zone;
            }

            @Override
            public Clock withZone(ZoneId other) {
                return self.withZone(other);
            }

            @Override
            public Instant instant() {
                return self.instant();
            }
        };
    }

    @Override
    public Instant instant() {
        State s = state.get();
        return switch (s.mode()) {
            case SYSTEM -> base.instant();
            case FIXED -> s.fixed();
            case OFFSET -> base.instant().plus(s.offset());
        };
    }

    /** Real (non-overridden) time. */
    public Instant realInstant() {
        return base.instant();
    }

    public ClockMode mode() {
        return state.get().mode();
    }

    public void setFixed(Instant instant) {
        state.set(new State(ClockMode.FIXED, Objects.requireNonNull(instant), Duration.ZERO));
    }

    public void setOffset(Duration offset) {
        state.set(new State(ClockMode.OFFSET, null, Objects.requireNonNull(offset)));
    }

    public void reset() {
        state.set(SYSTEM);
    }
}
