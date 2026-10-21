package vn.hsr.ticket.identity.flow;

import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.assertThatThrownBy;

import java.time.Duration;
import java.util.UUID;
import org.junit.jupiter.api.Test;
import vn.hsr.ticket.identity.auth.api.ForgotPasswordCommand;
import vn.hsr.ticket.identity.auth.api.PasswordLoginCommand;
import vn.hsr.ticket.identity.auth.api.RegisterCommand;
import vn.hsr.ticket.identity.auth.api.RequestOtpCommand;
import vn.hsr.ticket.identity.auth.api.ResetPasswordCommand;
import vn.hsr.ticket.identity.auth.api.VerifyMfaCommand;
import vn.hsr.ticket.identity.shared.kernel.DomainException;
import vn.hsr.ticket.identity.shared.kernel.IdentityError;
import vn.hsr.ticket.identity.shared.kernel.Topics;
import vn.hsr.ticket.identity.support.Wiring;

class MfaAndPasswordResetTest {

    private static final String PASSWORD = "Mat-khau-dai-1";

    private final Wiring w = new Wiring();

    private UUID register() {
        w.auth.requestLoginOtp(new RequestOtpCommand("CUSTOMER", "0912345678", "1.2.3.4"));
        UUID id = w.auth.register(new RegisterCommand("CUSTOMER", "0912345678", w.sender.lastCode, null, "APP",
                "dev-1", "1.2.3.4", "req-1", Wiring.requiredConsents(), PASSWORD)).userId();
        w.clock.advance(Duration.ofMinutes(1));
        return id;
    }

    private PasswordLoginCommand login(String deviceRef) {
        return new PasswordLoginCommand("CUSTOMER", "0912345678", PASSWORD, "APP", deviceRef, "1.2.3.4", "req-2");
    }

    private static IdentityError code(Throwable t) {
        return ((DomainException) t).error();
    }

    // ---- MFA

    @Test
    void thiet_bi_da_biet_dang_nhap_thang() {
        register();

        var result = w.auth.loginWithPassword(login("dev-1"));

        assertThat(result.mfaRequired()).isFalse();
        assertThat(result.tokens()).isNotNull();
    }

    @Test
    void thiet_bi_la_phai_qua_otp_roi_nhan_acr_2() {
        UUID userId = register();
        int sessionsBefore = w.sessions.listActive(userId).size();

        var challenge = w.auth.loginWithPassword(login("dev-2"));

        assertThat(challenge.mfaRequired()).isTrue();
        assertThat(challenge.tokens()).isNull();
        assertThat(w.sessions.listActive(userId)).hasSize(sessionsBefore);

        var result = w.auth.verifyMfa(new VerifyMfaCommand(challenge.mfaChallenge().mfaToken(), w.sender.lastCode,
                "1.2.3.4", "req-3"));

        assertThat(result.tokens().accessToken()).isNotBlank();
        assertThat(w.sessions.listActive(userId)).extracting(s -> s.authMethods())
                .anyMatch(m -> m.equals(java.util.List.of("pwd", "otp")));
        // Lần sau cùng thiết bị thì không phải MFA nữa.
        assertThat(w.auth.loginWithPassword(login("dev-2")).mfaRequired()).isFalse();
    }

    @Test
    void khong_khai_device_ref_luon_phai_mfa() {
        register();

        assertThat(w.auth.loginWithPassword(login(null)).mfaRequired()).isTrue();
    }

    @Test
    void mfa_token_dung_mot_lan() {
        register();
        var challenge = w.auth.loginWithPassword(login("dev-2")).mfaChallenge();
        String otp = w.sender.lastCode;
        w.auth.verifyMfa(new VerifyMfaCommand(challenge.mfaToken(), otp, "1.2.3.4", null));

        assertThatThrownBy(() -> w.auth.verifyMfa(new VerifyMfaCommand(challenge.mfaToken(), otp, "1.2.3.4", null)))
                .satisfies(e -> assertThat(code(e)).isEqualTo(IdentityError.OTP_INVALID));
    }

    @Test
    void otp_sai_ba_lan_thi_khoa_va_token_khong_cap_phien() {
        UUID userId = register();
        int before = w.sessions.listActive(userId).size();
        var challenge = w.auth.loginWithPassword(login("dev-2")).mfaChallenge();

        for (int i = 0; i < 3; i++) {
            assertThatThrownBy(() -> w.auth.verifyMfa(new VerifyMfaCommand(challenge.mfaToken(), "000000", "1.2.3.4", null)))
                    .isInstanceOf(DomainException.class);
        }
        assertThatThrownBy(() -> w.auth.verifyMfa(new VerifyMfaCommand(challenge.mfaToken(), w.sender.lastCode, "1.2.3.4", null)))
                .satisfies(e -> assertThat(code(e)).isEqualTo(IdentityError.OTP_LOCKED));
        assertThat(w.sessions.listActive(userId)).hasSize(before);
    }

    @Test
    void token_la_hoac_het_han_bi_tu_choi() {
        register();
        assertThatThrownBy(() -> w.auth.verifyMfa(new VerifyMfaCommand("khong-co", "123456", "1.2.3.4", null)))
                .satisfies(e -> assertThat(code(e)).isEqualTo(IdentityError.OTP_INVALID));

        var challenge = w.auth.loginWithPassword(login("dev-2")).mfaChallenge();
        w.mfaChallenges.expireAll();
        assertThatThrownBy(() -> w.auth.verifyMfa(new VerifyMfaCommand(challenge.mfaToken(), w.sender.lastCode, "1.2.3.4", null)))
                .satisfies(e -> assertThat(code(e)).isEqualTo(IdentityError.OTP_INVALID));
    }

    @Test
    void sai_mat_khau_khong_gui_otp_mfa() {
        register();
        String lastBefore = w.sender.lastCode;
        var bad = new PasswordLoginCommand("CUSTOMER", "0912345678", "sai-mat-khau-1", "APP", "dev-2", "1.2.3.4", null);

        assertThatThrownBy(() -> w.auth.loginWithPassword(bad)).isInstanceOf(DomainException.class);
        assertThat(w.sender.lastCode).isEqualTo(lastBefore);
    }

    // ---- quên mật khẩu

    @Test
    void quen_mat_khau_dat_lai_goi_khoa_va_thu_hoi_phien() {
        UUID userId = register();
        for (int i = 0; i < 5; i++) {
            assertThatThrownBy(() -> w.auth.loginWithPassword(new PasswordLoginCommand("CUSTOMER", "0912345678",
                    "sai-mat-khau-1", "APP", "dev-1", "1.2.3.4", null))).isInstanceOf(DomainException.class);
        }
        assertThat(w.throttle.isLocked(userId)).isTrue();

        w.auth.requestPasswordReset(new ForgotPasswordCommand("CUSTOMER", "0912345678", "1.2.3.4"));
        w.auth.resetPassword(new ResetPasswordCommand("CUSTOMER", "0912345678", w.sender.lastCode, "Mat-khau-moi-22",
                "1.2.3.4"));

        assertThat(w.throttle.isLocked(userId)).isFalse();
        assertThat(w.sessions.listActive(userId)).isEmpty();
        assertThat(w.outbox.count(Topics.CREDENTIAL_CHANGED)).isEqualTo(1);
        var result = w.auth.loginWithPassword(new PasswordLoginCommand("CUSTOMER", "0912345678", "Mat-khau-moi-22",
                "APP", "dev-1", "1.2.3.4", null));
        assertThat(result.tokens()).isNotNull();
    }

    @Test
    void so_la_nhan_phan_hoi_giong_so_that_va_khong_gui_otp() {
        register();
        String lastBefore = w.sender.lastCode;

        var unknown = w.auth.requestPasswordReset(new ForgotPasswordCommand("CUSTOMER", "0987654321", "1.2.3.4"));

        assertThat(unknown.resendAfterSeconds()).isEqualTo(60);
        assertThat(w.sender.lastCode).isEqualTo(lastBefore);
        assertThatThrownBy(() -> w.auth.resetPassword(new ResetPasswordCommand("CUSTOMER", "0987654321", "123456",
                "Mat-khau-moi-22", "1.2.3.4"))).satisfies(e -> assertThat(code(e)).isEqualTo(IdentityError.OTP_INVALID));
    }

    @Test
    void gui_lai_quen_mat_khau_trong_60_giay_bi_gioi_han_nhu_nhau() {
        register();
        w.auth.requestPasswordReset(new ForgotPasswordCommand("CUSTOMER", "0912345678", "1.2.3.4"));
        w.auth.requestPasswordReset(new ForgotPasswordCommand("CUSTOMER", "0987654321", "1.2.3.4"));

        assertThatThrownBy(() -> w.auth.requestPasswordReset(new ForgotPasswordCommand("CUSTOMER", "0912345678", "1.2.3.4")))
                .satisfies(e -> assertThat(code(e)).isEqualTo(IdentityError.RATE_LIMITED));
        assertThatThrownBy(() -> w.auth.requestPasswordReset(new ForgotPasswordCommand("CUSTOMER", "0987654321", "1.2.3.4")))
                .satisfies(e -> assertThat(code(e)).isEqualTo(IdentityError.RATE_LIMITED));
    }

    @Test
    void mat_khau_yeu_khi_dat_lai_khong_mat_otp() {
        register();
        w.auth.requestPasswordReset(new ForgotPasswordCommand("CUSTOMER", "0912345678", "1.2.3.4"));
        String otp = w.sender.lastCode;

        assertThatThrownBy(() -> w.auth.resetPassword(new ResetPasswordCommand("CUSTOMER", "0912345678", otp, "ngan",
                "1.2.3.4"))).satisfies(e -> assertThat(code(e)).isEqualTo(IdentityError.VALIDATION_FAILED));
        w.auth.resetPassword(new ResetPasswordCommand("CUSTOMER", "0912345678", otp, "Mat-khau-moi-22", "1.2.3.4"));
    }
}
