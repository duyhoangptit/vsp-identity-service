package vn.hsr.ticket.identity.session;

import static org.assertj.core.api.Assertions.assertThat;

import java.time.Duration;
import java.time.Instant;
import java.util.List;
import java.util.UUID;
import org.junit.jupiter.api.Test;
import vn.hsr.ticket.identity.auth.api.RegisterCommand;
import vn.hsr.ticket.identity.auth.api.RequestOtpCommand;
import vn.hsr.ticket.identity.session.api.SessionView;
import vn.hsr.ticket.identity.support.Wiring;

class SessionQueriesTest {

    private final Wiring w = new Wiring();

    private UUID register() {
        w.auth.requestLoginOtp(new RequestOtpCommand("CUSTOMER", "0912345678", "1.2.3.4"));
        return w.auth.register(new RegisterCommand("CUSTOMER", "0912345678", w.sender.lastCode, null, "APP", "dev-1",
                "1.2.3.4", "req-1", Wiring.requiredConsents())).userId();
    }

    @Test
    void phien_bi_thu_hoi_thi_token_cua_phien_do_bi_coi_la_thu_hoi() {
        UUID uid = register();
        UUID sid = w.issuer.last.sessionId();
        Instant iat = w.issuer.last.issuedAt();
        assertThat(w.sessions.isTokenRevoked(sid, uid, iat)).isFalse();
        w.sessions.revoke(sid, "LOGOUT");
        assertThat(w.sessions.isTokenRevoked(sid, uid, iat)).isTrue();
    }

    @Test
    void moc_uid_chan_token_co_iat_nho_hon_hoac_bang_moc_va_cho_qua_token_moi_hon() {
        UUID uid = register();
        UUID sid = w.issuer.last.sessionId();
        Instant iat = w.issuer.last.issuedAt();
        w.sessions.revokeAll(uid, "LOGOUT_ALL");
        Instant mark = w.denylist.users.get(uid);
        assertThat(w.sessions.isTokenRevoked(UUID.randomUUID(), uid, mark)).isTrue();
        assertThat(w.sessions.isTokenRevoked(UUID.randomUUID(), uid, mark.minusSeconds(5))).isTrue();
        assertThat(w.sessions.isTokenRevoked(UUID.randomUUID(), uid, mark.plusSeconds(1))).isFalse();
        assertThat(w.sessions.isTokenRevoked(sid, uid, iat)).isTrue();
    }

    @Test
    void khong_co_dau_vet_thu_hoi_thi_token_hop_le() {
        assertThat(w.sessions.isTokenRevoked(UUID.randomUUID(), UUID.randomUUID(), w.clock.instant())).isFalse();
    }

    @Test
    void danh_sach_phien_chi_gom_phien_con_hieu_luc_cua_nguoi_dung_moi_nhat_truoc() {
        UUID uid = register();
        UUID first = w.issuer.last.sessionId();
        w.clock.advance(Duration.ofMinutes(2));
        w.auth.requestLoginOtp(new RequestOtpCommand("CUSTOMER", "0912345678", "1.2.3.4"));
        w.auth.loginWithOtp(new vn.hsr.ticket.identity.auth.api.OtpLoginCommand("CUSTOMER", "0912345678",
                w.sender.lastCode, "WEB", "dev-2", "1.2.3.4", "req-2"));
        UUID second = w.issuer.last.sessionId();
        w.clock.advance(Duration.ofMinutes(2));
        w.auth.requestLoginOtp(new RequestOtpCommand("CUSTOMER", "0912345678", "1.2.3.4"));
        w.auth.loginWithOtp(new vn.hsr.ticket.identity.auth.api.OtpLoginCommand("CUSTOMER", "0912345678",
                w.sender.lastCode, "APP", "dev-3", "1.2.3.4", "req-3"));
        UUID third = w.issuer.last.sessionId();
        w.sessions.revoke(second, "LOGOUT");

        List<SessionView> sessions = w.sessions.listActive(uid);

        assertThat(sessions).extracting(SessionView::id).containsExactly(third, first);
        assertThat(w.sessions.listActive(UUID.randomUUID())).isEmpty();
    }

    @Test
    void phien_het_han_khong_nam_trong_danh_sach() {
        UUID uid = register();
        w.clock.advance(Duration.ofDays(31));
        assertThat(w.sessions.listActive(uid)).isEmpty();
    }
}
