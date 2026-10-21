package vn.hsr.ticket.identity.flow;

import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.assertThatThrownBy;

import java.time.Duration;
import java.util.List;
import org.junit.jupiter.api.Test;
import vn.hsr.ticket.identity.auth.api.OtpLoginCommand;
import vn.hsr.ticket.identity.auth.api.RegisterCommand;
import vn.hsr.ticket.identity.auth.api.RequestOtpCommand;
import vn.hsr.ticket.identity.shared.kernel.DomainException;
import vn.hsr.ticket.identity.shared.kernel.IdentityError;
import vn.hsr.ticket.identity.shared.kernel.Topics;
import vn.hsr.ticket.identity.support.Wiring;

class OtpLoginFlowTest {

    private final Wiring w = new Wiring();

    private OtpLoginCommand login(String code) {
        return new OtpLoginCommand("CUSTOMER", "0912345678", code, "APP", "dev-1", "1.2.3.4", "req-1");
    }

    private RegisterCommand registration(String code) {
        return new RegisterCommand("CUSTOMER", "0912345678", code, null, "APP", "dev-1", "1.2.3.4", "req-1", Wiring.requiredConsents());
    }

    private void requestOtp() {
        w.auth.requestLoginOtp(new RequestOtpCommand("CUSTOMER", "0912345678", "1.2.3.4"));
    }

    @Test
    void dang_ky_lan_dau_tao_tai_khoan_phat_su_kien() {
        requestOtp();
        var result = w.auth.register(registration(w.sender.lastCode));
        assertThat(result.newUser()).isTrue();
        assertThat(result.tokens().accessToken()).startsWith("jwt.");
        assertThat(w.outbox.count(Topics.USER_REGISTERED)).isEqualTo(1);
        assertThat(w.outbox.count(Topics.LOGIN_SUCCEEDED)).isEqualTo(1);
        assertThat(w.sender.lastPhone).isEqualTo("+84912345678");
    }

    @Test
    void dang_nhap_lan_hai_khong_dang_ky_lai() {
        requestOtp();
        w.auth.register(registration(w.sender.lastCode));
        w.clock.advance(Duration.ofMinutes(2));
        requestOtp();
        var result = w.auth.loginWithOtp(login(w.sender.lastCode));
        assertThat(result.newUser()).isFalse();
        assertThat(w.outbox.count(Topics.USER_REGISTERED)).isEqualTo(1);
    }

    @Test
    void otp_sai_nhieu_lan_bi_khoa() {
        requestOtp();
        for (int i = 0; i < 2; i++) {
            assertThatThrownBy(() -> w.auth.loginWithOtp(login("000000")))
                    .isInstanceOfSatisfying(DomainException.class,
                            e -> assertThat(e.error()).isEqualTo(IdentityError.OTP_INVALID));
        }
        assertThatThrownBy(() -> w.auth.loginWithOtp(login("000000")))
                .isInstanceOfSatisfying(DomainException.class,
                        e -> assertThat(e.error()).isEqualTo(IdentityError.OTP_LOCKED));
    }

    @Test
    void otp_dung_mot_lan_khong_dung_lai_duoc() {
        requestOtp();
        String code = w.sender.lastCode;
        w.auth.register(registration(code));
        assertThatThrownBy(() -> w.auth.loginWithOtp(login(code))).isInstanceOf(DomainException.class);
    }

    @Test
    void gui_lai_otp_trong_thoi_gian_cho_bi_chan() {
        requestOtp();
        assertThatThrownBy(this::requestOtp).isInstanceOfSatisfying(DomainException.class,
                e -> assertThat(e.error()).isEqualTo(IdentityError.RATE_LIMITED));
    }

    @Test
    void refresh_xoay_token_va_phat_hien_tai_su_dung() {
        requestOtp();
        var first = w.auth.register(registration(w.sender.lastCode)).tokens();
        var second = w.auth.refresh(first.refreshToken());
        assertThat(second.refreshToken()).isNotEqualTo(first.refreshToken());

        w.clock.advance(Duration.ofSeconds(30));
        assertThatThrownBy(() -> w.auth.refresh(first.refreshToken())).isInstanceOfSatisfying(DomainException.class,
                e -> assertThat(e.error()).isEqualTo(IdentityError.REFRESH_TOKEN_INVALID));
        assertThat(w.outbox.count(Topics.TOKEN_REUSE_DETECTED)).isEqualTo(1);
        assertThat(w.outbox.count(Topics.SESSION_REVOKED)).isEqualTo(1);
        assertThat(w.denylist.denied).hasSize(1);
        // token mới cũng vô hiệu vì phiên đã bị thu hồi
        assertThatThrownBy(() -> w.auth.refresh(second.refreshToken())).isInstanceOf(DomainException.class);
    }

    @Test
    void trinh_lai_token_cu_trong_grace_van_duoc_cap_token_moi() {
        requestOtp();
        var first = w.auth.register(registration(w.sender.lastCode)).tokens();
        w.auth.refresh(first.refreshToken());
        w.clock.advance(Duration.ofSeconds(5));
        assertThat(w.auth.refresh(first.refreshToken()).refreshToken()).isNotBlank();
        assertThat(w.outbox.count(Topics.TOKEN_REUSE_DETECTED)).isZero();
    }

    @Test
    void dang_xuat_thu_hoi_phien() {
        requestOtp();
        var result = w.auth.register(registration(w.sender.lastCode));
        var sid = w.issuer.last.sessionId();
        w.auth.logout(sid, result.tokens().refreshToken());
        assertThat(w.sessions.findActive(sid)).isEmpty();
        assertThatThrownBy(() -> w.auth.refresh(result.tokens().refreshToken())).isInstanceOf(DomainException.class);
    }

    @Test
    void dang_nhap_so_chua_dang_ky_bi_tu_choi_va_khong_tao_tai_khoan() {
        requestOtp();
        assertThatThrownBy(() -> w.auth.loginWithOtp(login(w.sender.lastCode)))
                .isInstanceOfSatisfying(DomainException.class,
                        e -> assertThat(e.error()).isEqualTo(IdentityError.ACCOUNT_NOT_REGISTERED));
        assertThat(w.outbox.count(Topics.USER_REGISTERED)).isZero();
        assertThat(w.outbox.count(Topics.LOGIN_SUCCEEDED)).isZero();
    }

    @Test
    void dang_ky_so_da_co_tai_khoan_bi_tu_choi() {
        requestOtp();
        w.auth.register(registration(w.sender.lastCode));
        w.clock.advance(Duration.ofMinutes(2));
        requestOtp();
        assertThatThrownBy(() -> w.auth.register(registration(w.sender.lastCode)))
                .isInstanceOfSatisfying(DomainException.class,
                        e -> assertThat(e.error()).isEqualTo(IdentityError.IDENTIFIER_EXISTS));
        assertThat(w.outbox.count(Topics.USER_REGISTERED)).isEqualTo(1);
    }

    private String ticketFromRejectedLogin() {
        requestOtp();
        try {
            w.auth.loginWithOtp(login(w.sender.lastCode));
            throw new AssertionError("phải bị từ chối vì chưa đăng ký");
        } catch (DomainException e) {
            assertThat(e.error()).isEqualTo(IdentityError.ACCOUNT_NOT_REGISTERED);
            return (String) e.extensions().get("registrationTicket");
        }
    }

    private RegisterCommand registrationWithTicket(String ticket) {
        return new RegisterCommand("CUSTOMER", "0912345678", null, ticket, "APP", "dev-1", "1.2.3.4", "req-1",
                Wiring.requiredConsents());
    }

    @Test
    void dang_nhap_so_chua_dang_ky_nhan_ticket_de_dang_ky_khong_can_otp_moi() {
        String ticket = ticketFromRejectedLogin();
        assertThat(ticket).isNotBlank();
        int sent = w.sender.sent;
        var result = w.auth.register(registrationWithTicket(ticket));
        assertThat(result.newUser()).isTrue();
        assertThat(w.sender.sent).isEqualTo(sent);
    }

    @Test
    void ticket_dang_ky_chi_dung_mot_lan() {
        String ticket = ticketFromRejectedLogin();
        w.auth.register(registrationWithTicket(ticket));
        assertThatThrownBy(() -> w.auth.register(registrationWithTicket(ticket)))
                .isInstanceOfSatisfying(DomainException.class,
                        e -> assertThat(e.error()).isEqualTo(IdentityError.REGISTRATION_TICKET_INVALID));
    }

    @Test
    void ticket_cua_so_nay_khong_dung_duoc_cho_so_khac() {
        String ticket = ticketFromRejectedLogin();
        var other = new RegisterCommand("CUSTOMER", "0987654321", null, ticket, "APP", "dev-1", "1.2.3.4", "req-1",
                Wiring.requiredConsents());
        assertThatThrownBy(() -> w.auth.register(other)).isInstanceOfSatisfying(DomainException.class,
                e -> assertThat(e.error()).isEqualTo(IdentityError.REGISTRATION_TICKET_INVALID));
    }

    @Test
    void ticket_bi_tu_choi_vi_consent_van_con_hieu_luc_de_thu_lai() {
        String ticket = ticketFromRejectedLogin();
        var noConsent = new RegisterCommand("CUSTOMER", "0912345678", null, ticket, "APP", "dev-1", "1.2.3.4",
                "req-1", List.of());
        assertThatThrownBy(() -> w.auth.register(noConsent)).isInstanceOf(DomainException.class);
        assertThat(w.auth.register(registrationWithTicket(ticket)).newUser()).isTrue();
    }

    @Test
    void dang_ky_phai_co_dung_mot_trong_hai_otp_hoac_ticket() {
        var neither = new RegisterCommand("CUSTOMER", "0912345678", null, null, "APP", "dev-1", "1.2.3.4", "req-1",
                Wiring.requiredConsents());
        var both = new RegisterCommand("CUSTOMER", "0912345678", "123456", "t", "APP", "dev-1", "1.2.3.4", "req-1",
                Wiring.requiredConsents());
        for (var command : List.of(neither, both)) {
            assertThatThrownBy(() -> w.auth.register(command)).isInstanceOfSatisfying(DomainException.class,
                    e -> assertThat(e.error()).isEqualTo(IdentityError.VALIDATION_FAILED));
        }
    }
}
