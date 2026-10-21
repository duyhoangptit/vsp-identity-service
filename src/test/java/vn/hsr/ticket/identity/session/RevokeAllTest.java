package vn.hsr.ticket.identity.session;

import static org.assertj.core.api.Assertions.assertThat;

import java.util.List;
import java.util.UUID;
import org.junit.jupiter.api.Test;
import vn.hsr.ticket.identity.auth.api.OtpLoginCommand;
import vn.hsr.ticket.identity.auth.api.RegisterCommand;
import vn.hsr.ticket.identity.auth.api.RequestOtpCommand;
import vn.hsr.ticket.identity.support.Wiring;

class RevokeAllTest {

    private final Wiring w = new Wiring();

    @Test
    void thu_hoi_moi_phien_dat_moc_uid_va_deny_sid() {
        w.auth.requestLoginOtp(new RequestOtpCommand("CUSTOMER", "0912345678", "1.2.3.4"));
        var result = w.auth.register(new RegisterCommand("CUSTOMER", "0912345678", w.sender.lastCode, null, "APP",
                "dev-1", "1.2.3.4", "req-1", Wiring.requiredConsents()));
        UUID sid = w.issuer.last.sessionId();

        w.sessions.revokeAll(result.userId(), "LOGOUT_ALL");

        assertThat(w.denylist.denied).contains(sid);
        assertThat(w.denylist.users.get(result.userId())).isEqualTo(w.clock.instant());
        assertThat(w.sessions.findActive(sid)).isEmpty();
    }

    @Test
    void thu_hoi_moi_phien_ke_ca_khi_khong_con_phien_van_dat_moc_uid() {
        UUID uid = UUID.randomUUID();
        w.sessions.revokeAll(uid, "ACCOUNT_DISABLED");
        assertThat(w.denylist.users.get(uid)).isEqualTo(w.clock.instant());
    }

    @Test
    void token_cap_ngay_sau_thu_hoi_cung_giay_co_iat_lon_hon_moc_uid() {
        w.auth.requestLoginOtp(new RequestOtpCommand("CUSTOMER", "0912345678", "1.2.3.4"));
        var registered = w.auth.register(new RegisterCommand("CUSTOMER", "0912345678", w.sender.lastCode, null, "APP",
                "dev-1", "1.2.3.4", "req-1", Wiring.requiredConsents()));
        w.sessions.revokeAll(registered.userId(), "LOGOUT_ALL");
        long mark = w.denylist.users.get(registered.userId()).getEpochSecond();

        w.auth.requestLoginOtp(new RequestOtpCommand("CUSTOMER", "0912345678", "1.2.3.4"));
        w.auth.loginWithOtp(new OtpLoginCommand("CUSTOMER", "0912345678", w.sender.lastCode, "APP", "dev-1",
                "1.2.3.4", "req-2"));

        assertThat(w.issuer.last.issuedAt().getEpochSecond()).isGreaterThan(mark);
        assertThat(w.issuer.last.expiresAt()).isEqualTo(w.issuer.last.issuedAt().plusSeconds(900));
    }

    @Test
    void khong_co_moc_thu_hoi_thi_iat_la_thoi_diem_hien_tai() {
        w.auth.requestLoginOtp(new RequestOtpCommand("CUSTOMER", "0912345678", "1.2.3.4"));
        w.auth.register(new RegisterCommand("CUSTOMER", "0912345678", w.sender.lastCode, null, "APP", "dev-1",
                "1.2.3.4", "req-1", Wiring.requiredConsents()));
        assertThat(w.issuer.last.issuedAt()).isEqualTo(w.clock.instant());
    }
}
