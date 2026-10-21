package vn.hsr.ticket.identity.flow;

import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.assertThatThrownBy;

import java.time.Duration;
import java.util.List;
import java.util.UUID;
import org.junit.jupiter.api.Test;
import vn.hsr.ticket.identity.auth.api.OtpLoginCommand;
import vn.hsr.ticket.identity.auth.api.RegisterCommand;
import vn.hsr.ticket.identity.auth.api.RequestOtpCommand;
import vn.hsr.ticket.identity.shared.kernel.DomainException;
import vn.hsr.ticket.identity.shared.kernel.IdentityError;
import vn.hsr.ticket.identity.support.Wiring;

class LogoutTest {

    private final Wiring w = new Wiring();

    private vn.hsr.ticket.identity.auth.api.AuthResult register() {
        w.auth.requestLoginOtp(new RequestOtpCommand("CUSTOMER", "0912345678", "1.2.3.4"));
        return w.auth.register(new RegisterCommand("CUSTOMER", "0912345678", w.sender.lastCode, null, "APP", "dev-1",
                "1.2.3.4", "req-1", Wiring.requiredConsents()));
    }

    private vn.hsr.ticket.identity.auth.api.AuthResult login(String channel) {
        w.clock.advance(Duration.ofMinutes(2));
        w.auth.requestLoginOtp(new RequestOtpCommand("CUSTOMER", "0912345678", "1.2.3.4"));
        return w.auth.loginWithOtp(new OtpLoginCommand("CUSTOMER", "0912345678", w.sender.lastCode, channel,
                "dev-2", "1.2.3.4", "req-2"));
    }

    @Test
    void dang_xuat_voi_refresh_token_cua_phien_khac_bi_tu_choi_va_khong_thu_hoi_gi() {
        var first = register();
        UUID firstSid = w.issuer.last.sessionId();
        var second = login("WEB");
        UUID secondSid = w.issuer.last.sessionId();

        assertThatThrownBy(() -> w.auth.logout(firstSid, second.tokens().refreshToken()))
                .isInstanceOfSatisfying(DomainException.class,
                        e -> assertThat(e.error()).isEqualTo(IdentityError.REFRESH_TOKEN_INVALID));

        assertThat(w.sessions.findActive(firstSid)).isPresent();
        assertThat(w.sessions.findActive(secondSid)).isPresent();
        assertThat(w.auth.refresh(second.tokens().refreshToken()).refreshToken()).isNotBlank();
        assertThat(first.tokens().refreshToken()).isNotBlank();
    }

    @Test
    void dang_xuat_dung_phien_thu_hoi_phien_va_refresh_token() {
        var result = register();
        UUID sid = w.issuer.last.sessionId();
        w.auth.logout(sid, result.tokens().refreshToken());
        assertThat(w.sessions.findActive(sid)).isEmpty();
        assertThatThrownBy(() -> w.auth.refresh(result.tokens().refreshToken())).isInstanceOf(DomainException.class);
    }

    @Test
    void dang_xuat_voi_refresh_token_khong_con_ton_tai_van_thu_hoi_phien_idempotent() {
        register();
        UUID sid = w.issuer.last.sessionId();
        w.auth.logout(sid, "token-khong-ton-tai");
        assertThat(w.sessions.findActive(sid)).isEmpty();
        w.auth.logout(sid, "token-khong-ton-tai");
    }

    @Test
    void dang_xuat_moi_noi_thu_hoi_moi_phien_va_dat_moc_uid() {
        var first = register();
        UUID firstSid = w.issuer.last.sessionId();
        var second = login("WEB");
        UUID secondSid = w.issuer.last.sessionId();

        w.auth.logoutAll(first.userId());

        assertThat(w.sessions.findActive(firstSid)).isEmpty();
        assertThat(w.sessions.findActive(secondSid)).isEmpty();
        assertThat(w.denylist.users).containsKey(first.userId());
        assertThatThrownBy(() -> w.auth.refresh(second.tokens().refreshToken())).isInstanceOf(DomainException.class);
        assertThat(List.of(firstSid, secondSid)).doesNotHaveDuplicates();
    }
}
