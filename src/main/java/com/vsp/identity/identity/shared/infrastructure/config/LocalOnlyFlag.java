package com.vsp.identity.shared.infrastructure.config;

import org.springframework.core.env.Environment;
import org.springframework.core.env.Profiles;

/**
 * Cờ chỉ dành cho máy dev: bật ngoài profile {@code local} (vd lọt qua biến môi trường) thì không cho service khởi
 * động, thay vì chỉ log cảnh báo.
 */
public final class LocalOnlyFlag {

    private LocalOnlyFlag() {
    }

    /** Trả lại {@code value}; ném nếu {@code value} là true mà profile {@code local} không bật. */
    public static boolean require(String name, boolean value, Environment environment) {
        if (value && !environment.acceptsProfiles(Profiles.of("local"))) {
            throw new IllegalStateException(name + "=true chỉ được bật ở profile local (máy dev)");
        }
        return value;
    }
}
