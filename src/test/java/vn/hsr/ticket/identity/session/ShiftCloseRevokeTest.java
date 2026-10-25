package vn.hsr.ticket.identity.session;

import static org.assertj.core.api.Assertions.assertThat;

import java.time.Duration;
import java.util.List;
import java.util.UUID;
import org.junit.jupiter.api.Test;
import vn.hsr.ticket.identity.session.api.OpenSessionCommand;
import vn.hsr.ticket.identity.session.api.SessionRevokedPayload;
import vn.hsr.ticket.identity.session.api.SessionView;
import vn.hsr.ticket.identity.shared.kernel.Topics;
import vn.hsr.ticket.identity.support.Wiring;

class ShiftCloseRevokeTest {

    private final Wiring w = new Wiring();
    private final UUID staff = UUID.randomUUID();

    private SessionView open(String channel) {
        return w.sessions.open(new OpenSessionCommand(staff, 2, channel, "dev-1", List.of("fed", "mfa"), 2,
                Duration.ofHours(8)));
    }

    @Test
    void chot_ca_chi_thu_hoi_phien_pos_mo_truoc_gio_chot() {
        SessionView pos = open("POS");
        SessionView backoffice = open("BO");
        w.clock.advance(Duration.ofHours(1));
        var closedAt = w.clock.instant();
        w.clock.advance(Duration.ofMinutes(5));
        SessionView nextShift = open("POS");

        int revoked = w.sessions.revokeChannel(staff, "POS", closedAt, "SHIFT_CLOSED");

        assertThat(revoked).isOne();
        assertThat(w.sessions.listActive(staff)).extracting(SessionView::id)
                .containsExactlyInAnyOrder(backoffice.id(), nextShift.id());
        assertThat(w.denylist.denied).contains(pos.id()).doesNotContain(backoffice.id(), nextShift.id());
        // Không đặt mốc theo người dùng: token của phiên BO và ca sau vẫn hợp lệ.
        assertThat(w.denylist.users).doesNotContainKey(staff);
        assertThat(w.outbox.messages).filteredOn(m -> m.topic().equals(Topics.SESSION_REVOKED)).singleElement()
                .extracting(m -> ((SessionRevokedPayload) m.payload()).reason()).isEqualTo("SHIFT_CLOSED");
    }

    @Test
    void su_kien_gui_lai_khong_thu_hoi_them() {
        open("POS");
        var closedAt = w.clock.instant().plusSeconds(1);
        w.sessions.revokeChannel(staff, "POS", closedAt, "SHIFT_CLOSED");

        assertThat(w.sessions.revokeChannel(staff, "POS", closedAt, "SHIFT_CLOSED")).isZero();
        assertThat(w.outbox.count(Topics.SESSION_REVOKED)).isOne();
    }
}
