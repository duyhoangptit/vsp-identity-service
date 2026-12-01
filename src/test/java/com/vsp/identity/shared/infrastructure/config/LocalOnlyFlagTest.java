package com.vsp.identity.shared.infrastructure.config;

import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.assertThatThrownBy;

import org.junit.jupiter.api.Test;
import org.springframework.mock.env.MockEnvironment;

class LocalOnlyFlagTest {

    private static final String NAME = "identity.staff-password.counts-as-mfa";

    @Test
    void co_bat_ngoai_profile_local_thi_khong_khoi_dong() {
        MockEnvironment env = new MockEnvironment();
        env.setActiveProfiles("prod");

        assertThatThrownBy(() -> LocalOnlyFlag.require(NAME, true, env))
                .isInstanceOf(IllegalStateException.class).hasMessageContaining(NAME);
    }

    @Test
    void co_bat_o_profile_local_thi_duoc() {
        MockEnvironment env = new MockEnvironment();
        env.setActiveProfiles("local", "container");

        assertThat(LocalOnlyFlag.require(NAME, true, env)).isTrue();
    }

    @Test
    void co_tat_thi_moi_profile_deu_duoc() {
        MockEnvironment env = new MockEnvironment();

        assertThat(LocalOnlyFlag.require(NAME, false, env)).isFalse();
    }
}
