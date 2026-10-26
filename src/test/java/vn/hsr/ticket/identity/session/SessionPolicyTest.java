package vn.hsr.ticket.identity.session;

import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.assertThatThrownBy;

import java.time.Duration;
import java.util.ArrayList;
import java.util.List;
import java.util.UUID;
import org.junit.jupiter.api.Test;
import vn.hsr.ticket.identity.session.api.OpenSessionCommand;
import vn.hsr.ticket.identity.session.api.SessionRevokedPayload;
import vn.hsr.ticket.identity.session.api.SessionView;
import vn.hsr.ticket.identity.shared.kernel.DomainException;
import vn.hsr.ticket.identity.shared.kernel.IdentityError;
import vn.hsr.ticket.identity.shared.kernel.Topics;
import vn.hsr.ticket.identity.support.Wiring;

/** Wiring: tenant 2 là realm nhân viên (3 phiên, idle 30 phút), tenant 1 là khách (5 phiên, không idle). */
class SessionPolicyTest {

    private final Wiring w = new Wiring();
    private final UUID user = UUID.randomUUID();

    private SessionView open(int tenantId) {
        SessionView view = w.sessions.open(new OpenSessionCommand(user, tenantId, tenantId == 2 ? "BO" : "APP",
                "dev-1", List.of("otp"), 1, Duration.ofHours(8)));
        w.clock.advance(Duration.ofSeconds(1));
        return view;
    }

    private List<String> revokeReasons() {
        return w.outbox.messages.stream().filter(m -> m.topic().equals(Topics.SESSION_REVOKED))
                .map(m -> ((SessionRevokedPayload) m.payload()).reason()).toList();
    }

    @Test
    void nhan_vien_qua_3_phien_thi_thu_hoi_phien_cu_nhat() {
        List<SessionView> opened = new ArrayList<>();
        for (int i = 0; i < 4; i++) {
            opened.add(open(2));
        }

        assertThat(w.sessions.listActive(user)).extracting(SessionView::id)
                .containsExactlyInAnyOrder(opened.get(1).id(), opened.get(2).id(), opened.get(3).id());
        assertThat(w.denylist.denied).contains(opened.get(0).id());
        assertThat(revokeReasons()).containsExactly("SESSION_LIMIT");
    }

    @Test
    void khach_qua_5_phien_thi_thu_hoi_phien_cu_nhat() {
        List<SessionView> opened = new ArrayList<>();
        for (int i = 0; i < 6; i++) {
            opened.add(open(1));
        }

        assertThat(w.sessions.listActive(user)).hasSize(5).extracting(SessionView::id)
                .doesNotContain(opened.get(0).id());
        assertThat(revokeReasons()).containsExactly("SESSION_LIMIT");
    }

    @Test
    void phien_nhan_vien_khong_refresh_qua_30_phut_bi_thu_hoi() {
        var pair = w.tokens.issue(open(2), "2");
        w.clock.advance(Duration.ofMinutes(31));

        assertThatThrownBy(() -> w.tokens.refresh(pair.refreshToken()))
                .isInstanceOfSatisfying(DomainException.class,
                        e -> assertThat(e.error()).isEqualTo(IdentityError.SESSION_REVOKED));
        assertThat(w.sessions.listActive(user)).isEmpty();
        assertThat(revokeReasons()).containsExactly("EXPIRED");
    }

    @Test
    void refresh_deu_trong_30_phut_thi_phien_nhan_vien_con_song_qua_moc_30_phut() {
        var pair = w.tokens.issue(open(2), "2");
        w.clock.advance(Duration.ofMinutes(25));
        pair = w.tokens.refresh(pair.refreshToken());
        w.clock.advance(Duration.ofMinutes(25));

        assertThat(w.tokens.refresh(pair.refreshToken()).accessToken()).isNotBlank();
        assertThat(w.sessions.listActive(user)).hasSize(1);
    }

    @Test
    void phien_khach_khong_bi_gioi_han_idle() {
        var pair = w.tokens.issue(open(1), "1");
        w.clock.advance(Duration.ofHours(7));

        assertThat(w.tokens.refresh(pair.refreshToken()).accessToken()).isNotBlank();
    }
}
