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

    /** Device trust token cấp lúc đăng ký trên "dev-1". */
    private String trust;

    private UUID register() {
        w.auth.requestLoginOtp(new RequestOtpCommand("CUSTOMER", "0912345678", "1.2.3.4"));
        var result = w.auth.register(new RegisterCommand("CUSTOMER", "0912345678", w.sender.lastCode, null, "APP",
                "dev-1", "1.2.3.4", "req-1", Wiring.requiredConsents(), PASSWORD));
        trust = result.deviceTrustToken();
        w.clock.advance(Duration.ofMinutes(1));
        return result.userId();
    }

    private PasswordLoginCommand login(String deviceTrustToken) {
        return new PasswordLoginCommand("CUSTOMER", "0912345678", PASSWORD, "APP", "dev-x", deviceTrustToken,
                "1.2.3.4", "req-2");
    }

    private static IdentityError code(Throwable t) {
        return ((DomainException) t).error();
    }

    // ---- MFA

    @Test
    void thiet_bi_da_biet_dang_nhap_thang() {
        register();
        assertThat(trust).isNotBlank();

        var result = w.auth.loginWithPassword(login(trust));

        assertThat(result.mfaRequired()).isFalse();
        assertThat(result.tokens()).isNotNull();
    }

    @Test
    void policy_khong_bat_trigger_new_device_thi_thiet_bi_la_khong_phai_otp() {
        register();
        w.policyRepository.yaml.put(1, "mfa:\n  triggers: [SENSITIVE_ACTION]\n");
        w.clock.advance(Duration.ofSeconds(61));

        var result = w.auth.loginWithPassword(login(null));

        assertThat(result.mfaRequired()).isFalse();
        assertThat(result.tokens()).isNotNull();
    }

    @Test
    void thiet_bi_la_phai_qua_otp_roi_nhan_acr_2() {
        UUID userId = register();
        int sessionsBefore = w.sessions.listActive(userId).size();

        var challenge = w.auth.loginWithPassword(login(null));

        assertThat(challenge.mfaRequired()).isTrue();
        assertThat(challenge.tokens()).isNull();
        assertThat(w.sessions.listActive(userId)).hasSize(sessionsBefore);

        var result = w.auth.verifyMfa(new VerifyMfaCommand(challenge.mfaChallenge().mfaToken(), w.sender.lastCode,
                "1.2.3.4", "req-3"));

        assertThat(result.tokens().accessToken()).isNotBlank();
        assertThat(w.sessions.listActive(userId)).extracting(s -> s.authMethods())
                .anyMatch(m -> m.equals(java.util.List.of("pwd", "otp")));
        // Qua MFA thì nhận trust token mới: lần sau gửi kèm thì không phải MFA nữa.
        assertThat(result.deviceTrustToken()).isNotBlank().isNotEqualTo(trust);
        var again = w.auth.loginWithPassword(login(result.deviceTrustToken()));
        assertThat(again.mfaRequired()).isFalse();
        // Đăng nhập mật khẩu không qua OTP thì không cấp thêm token.
        assertThat(again.deviceTrustToken()).isNull();
    }

    @Test
    void khong_co_hoac_sai_trust_token_phai_mfa_du_device_ref_trung() {
        register();

        assertThat(w.auth.loginWithPassword(login(null)).mfaRequired()).isTrue();
        w.clock.advance(Duration.ofSeconds(61));   // qua cooldown gửi lại OTP
        assertThat(w.auth.loginWithPassword(login("doan-bua")).mfaRequired()).isTrue();
        w.clock.advance(Duration.ofSeconds(61));
        // deviceRef giống hệt lúc đăng ký nhưng không có token: vẫn phải MFA (không tin giá trị client tự khai).
        assertThat(w.auth.loginWithPassword(new PasswordLoginCommand("CUSTOMER", "0912345678", PASSWORD, "APP",
                "dev-1", null, "1.2.3.4", "req-2")).mfaRequired()).isTrue();
    }

    @Test
    void trust_token_cua_nguoi_khac_khong_dung_duoc() {
        register();
        w.auth.requestLoginOtp(new RequestOtpCommand("CUSTOMER", "0987654321", "1.2.3.4"));
        String otherTrust = w.auth.register(new RegisterCommand("CUSTOMER", "0987654321", w.sender.lastCode, null,
                "APP", "dev-9", "1.2.3.4", "req-9", Wiring.requiredConsents(), PASSWORD)).deviceTrustToken();

        assertThat(w.auth.loginWithPassword(login(otherTrust)).mfaRequired()).isTrue();
    }

    @Test
    void dang_nhap_otp_cung_cap_trust_token() {
        register();
        w.auth.requestLoginOtp(new RequestOtpCommand("CUSTOMER", "0912345678", "1.2.3.4"));
        var otpLogin = w.auth.loginWithOtp(new vn.hsr.ticket.identity.auth.api.OtpLoginCommand("CUSTOMER",
                "0912345678", w.sender.lastCode, "APP", "dev-3", "1.2.3.4", "req-4"));

        assertThat(w.auth.loginWithPassword(login(otpLogin.deviceTrustToken())).mfaRequired()).isFalse();
    }

    @Test
    void dang_xuat_moi_noi_bo_tin_cay_moi_thiet_bi() {
        UUID userId = register();

        w.auth.logoutAll(userId);

        assertThat(w.auth.loginWithPassword(login(trust)).mfaRequired()).isTrue();
    }

    @Test
    void mfa_token_dung_mot_lan() {
        register();
        var challenge = w.auth.loginWithPassword(login(null)).mfaChallenge();
        String otp = w.sender.lastCode;
        w.auth.verifyMfa(new VerifyMfaCommand(challenge.mfaToken(), otp, "1.2.3.4", null));

        assertThatThrownBy(() -> w.auth.verifyMfa(new VerifyMfaCommand(challenge.mfaToken(), otp, "1.2.3.4", null)))
                .satisfies(e -> assertThat(code(e)).isEqualTo(IdentityError.OTP_INVALID));
    }

    @Test
    void otp_sai_ba_lan_thi_khoa_va_token_khong_cap_phien() {
        UUID userId = register();
        int before = w.sessions.listActive(userId).size();
        var challenge = w.auth.loginWithPassword(login(null)).mfaChallenge();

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

        var challenge = w.auth.loginWithPassword(login(null)).mfaChallenge();
        w.mfaChallenges.expireAll();
        assertThatThrownBy(() -> w.auth.verifyMfa(new VerifyMfaCommand(challenge.mfaToken(), w.sender.lastCode, "1.2.3.4", null)))
                .satisfies(e -> assertThat(code(e)).isEqualTo(IdentityError.OTP_INVALID));
    }

    @Test
    void sai_mat_khau_khong_gui_otp_mfa() {
        register();
        String lastBefore = w.sender.lastCode;
        var bad = new PasswordLoginCommand("CUSTOMER", "0912345678", "sai-mat-khau-1", "APP", "dev-2", null, "1.2.3.4", null);

        assertThatThrownBy(() -> w.auth.loginWithPassword(bad)).isInstanceOf(DomainException.class);
        assertThat(w.sender.lastCode).isEqualTo(lastBefore);
    }

    // ---- quên mật khẩu

    @Test
    void quen_mat_khau_dat_lai_goi_khoa_va_thu_hoi_phien() {
        UUID userId = register();
        for (int i = 0; i < 5; i++) {
            assertThatThrownBy(() -> w.auth.loginWithPassword(new PasswordLoginCommand("CUSTOMER", "0912345678",
                    "sai-mat-khau-1", "APP", "dev-1", trust, "1.2.3.4", null))).isInstanceOf(DomainException.class);
        }
        assertThat(w.throttle.isLocked(userId)).isTrue();

        w.auth.requestPasswordReset(new ForgotPasswordCommand("CUSTOMER", "0912345678", "1.2.3.4"));
        w.auth.resetPassword(new ResetPasswordCommand("CUSTOMER", "0912345678", w.sender.lastCode, "Mat-khau-moi-22",
                "1.2.3.4"));

        assertThat(w.throttle.isLocked(userId)).isFalse();
        assertThat(w.sessions.listActive(userId)).isEmpty();
        assertThat(w.outbox.count(Topics.CREDENTIAL_CHANGED)).isEqualTo(1);
        var result = w.auth.loginWithPassword(new PasswordLoginCommand("CUSTOMER", "0912345678", "Mat-khau-moi-22",
                "APP", "dev-1", trust, "1.2.3.4", null));
        // Quên mật khẩu bỏ tin cậy mọi thiết bị: mật khẩu mới đúng nhưng vẫn phải MFA.
        assertThat(result.mfaRequired()).isTrue();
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
