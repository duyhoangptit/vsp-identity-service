package vn.hsr.ticket.identity.session;

import static org.assertj.core.api.Assertions.assertThat;

import java.time.Duration;
import java.util.List;
import java.util.UUID;
import org.junit.jupiter.api.Test;
import vn.hsr.ticket.identity.session.api.OpenSessionCommand;
import vn.hsr.ticket.identity.session.api.SessionPurgeResult;
import vn.hsr.ticket.identity.session.api.SessionView;
import vn.hsr.ticket.identity.support.Wiring;

/** Job {@code identity_session_purge}. */
class SessionPurgeTest {

    private static final Duration RETENTION = Duration.ofDays(90);
    private static final Duration ANONYMIZE = Duration.ofDays(365);

    private final Wiring w = new Wiring();
    private final UUID user = w.accounts.createFederatedAccount("CUSTOMER").id();

    private SessionView open(Duration ttl) {
        return w.sessions.open(new OpenSessionCommand(user, 1, "APP", null, List.of("otp"), 1, ttl));
    }

    @Test
    void xoa_phien_het_han_qua_90_ngay_giu_phien_moi_hon() {
        SessionView old = open(Duration.ofDays(30));
        w.clock.advance(Duration.ofDays(100));
        SessionView recent = open(Duration.ofDays(30));
        w.clock.advance(Duration.ofDays(21));
        // old hết hạn từ 91 ngày trước, recent mới hết hạn hoặc còn hạn.

        SessionPurgeResult result = w.sessions.purge(RETENTION, ANONYMIZE, 100, 10);

        assertThat(result).isEqualTo(new SessionPurgeResult(1, 0, true));
        assertThat(w.sessionRepository.findById(old.id())).isEmpty();
        assertThat(w.sessionRepository.findById(recent.id())).isPresent();
    }

    @Test
    void phien_da_thu_hoi_bi_xoa_theo_han_ban_dau() {
        SessionView revoked = open(Duration.ofDays(30));
        w.sessions.revoke(revoked.id(), "LOGOUT");
        w.clock.advance(Duration.ofDays(119));
        assertThat(w.sessions.purge(RETENTION, ANONYMIZE, 100, 10).deleted()).isZero();

        w.clock.advance(Duration.ofDays(2));
        assertThat(w.sessions.purge(RETENTION, ANONYMIZE, 100, 10).deleted()).isOne();
    }

    @Test
    void chay_theo_lo_dung_khi_cham_so_lo_toi_da() {
        for (int i = 0; i < 5; i++) {
            open(Duration.ofDays(1));
        }
        w.clock.advance(Duration.ofDays(100));

        SessionPurgeResult first = w.sessions.purge(RETENTION, ANONYMIZE, 2, 2);
        assertThat(first.deleted()).isEqualTo(4);
        assertThat(first.complete()).isFalse();

        SessionPurgeResult second = w.sessions.purge(RETENTION, ANONYMIZE, 2, 2);
        assertThat(second).isEqualTo(new SessionPurgeResult(1, 0, true));
        assertThat(w.sessionRepository.size()).isZero();
    }
}
