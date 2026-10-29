package vn.hsr.ticket.identity.session;

import static org.assertj.core.api.Assertions.assertThat;

import java.time.Duration;
import java.util.List;
import java.util.UUID;
import org.junit.jupiter.api.Test;
import vn.hsr.ticket.identity.session.api.OpenSessionCommand;
import vn.hsr.ticket.identity.session.api.SessionView;
import vn.hsr.ticket.identity.shared.kernel.Topics;
import vn.hsr.ticket.identity.support.Wiring;

class DeviceSessionsTest {

    private final Wiring w = new Wiring();
    private final UUID user = UUID.randomUUID();
    private final UUID d1 = UUID.randomUUID();
    private final UUID d2 = UUID.randomUUID();

    private SessionView open(UUID device) {
        return w.sessions.open(new OpenSessionCommand(user, 1, "APP", null, List.of("devkey"), 2,
                Duration.ofDays(30), null, device));
    }

    @Test
    void phien_giu_user_device_id() {
        SessionView s = open(d1);

        assertThat(w.sessions.findActive(s.id()).orElseThrow().userDeviceId()).isEqualTo(d1);
    }

    @Test
    void thu_hoi_theo_thiet_bi_chi_cham_phien_cua_thiet_bi_do() {
        SessionView a = open(d1);
        SessionView b = open(d1);
        SessionView c = open(d2);

        int revoked = w.sessions.revokeDevice(user, d1, "DEVICE_REVOKED");

        assertThat(revoked).isEqualTo(2);
        assertThat(w.sessions.findActive(c.id())).isPresent();
        assertThat(w.sessions.findActive(a.id())).isEmpty();
        assertThat(w.denylist.denied).containsExactlyInAnyOrder(a.id(), b.id());
        assertThat(w.sessions.userRevokedSince(user)).isEmpty();
    }

    @Test
    void thu_hoi_theo_thiet_bi_idempotent() {
        open(d1);
        w.sessions.revokeDevice(user, d1, "DEVICE_REVOKED");

        assertThat(w.sessions.revokeDevice(user, d1, "DEVICE_REVOKED")).isZero();
        assertThat(w.outbox.count(Topics.SESSION_REVOKED)).isOne();
    }

    @Test
    void tach_thiet_bi_dat_user_device_id_ve_null() {
        SessionView s = open(d1);

        w.sessions.detachDevices(user);

        assertThat(w.sessions.findActive(s.id()).orElseThrow().userDeviceId()).isNull();
    }
}
