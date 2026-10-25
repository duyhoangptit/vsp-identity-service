package vn.hsr.ticket.identity.shared.kernel;

import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.assertThatThrownBy;

import org.junit.jupiter.api.Test;

class TopicsTest {

    @Test
    void topic_that_co_tien_to_env() {
        assertThat(Topics.qualified("dev", Topics.NOTIFICATION_OTP_REQUESTED))
                .isEqualTo("dev.notification.otp.requested.v1");
        assertThat(Topics.qualified("prod", Topics.USER_REGISTERED)).isEqualTo("prod.identity.user.registered.v1");
    }

    @Test
    void env_rong_hoac_co_dau_cham_bi_tu_choi() {
        assertThatThrownBy(() -> Topics.qualified(null, Topics.USER_REGISTERED))
                .isInstanceOf(IllegalArgumentException.class);
        assertThatThrownBy(() -> Topics.qualified("", Topics.USER_REGISTERED))
                .isInstanceOf(IllegalArgumentException.class);
        assertThatThrownBy(() -> Topics.qualified("dev.eu", Topics.USER_REGISTERED))
                .isInstanceOf(IllegalArgumentException.class);
        assertThatThrownBy(() -> Topics.qualified("Prod", Topics.USER_REGISTERED))
                .isInstanceOf(IllegalArgumentException.class);
    }
}
