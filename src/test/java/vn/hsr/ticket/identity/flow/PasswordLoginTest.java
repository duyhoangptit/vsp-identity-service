package vn.hsr.ticket.identity.flow;

import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.assertThatThrownBy;

import java.util.UUID;
import org.junit.jupiter.api.Test;
import vn.hsr.ticket.identity.auth.api.ChangePasswordCommand;
import vn.hsr.ticket.identity.auth.api.LoginFailedPayload;
import vn.hsr.ticket.identity.auth.api.PasswordLoginCommand;
import vn.hsr.ticket.identity.auth.api.RegisterCommand;
import vn.hsr.ticket.identity.auth.api.RequestOtpCommand;
import vn.hsr.ticket.identity.shared.kernel.DomainException;
import vn.hsr.ticket.identity.shared.kernel.IdentityError;
import vn.hsr.ticket.identity.shared.kernel.Topics;
import vn.hsr.ticket.identity.support.Wiring;

class PasswordLoginTest {

    private static final String PASSWORD = "Mat-khau-dai-1";

    private final Wiring w = new Wiring();

    /** Device trust token cấp lúc đăng ký: đăng nhập mật khẩu trên cùng thiết bị không phải MFA. */
    private String trust;

    private UUID register(String password) {
        w.auth.requestLoginOtp(new RequestOtpCommand("CUSTOMER", "0912345678", "1.2.3.4"));
        var result = w.auth.register(new RegisterCommand("CUSTOMER", "0912345678", w.sender.lastCode, null, "APP",
                "dev-1", "1.2.3.4", "req-1", Wiring.requiredConsents(), password));
        trust = result.deviceTrustToken();
        return result.userId();
    }

    private PasswordLoginCommand login(String phone, String password) {
        return new PasswordLoginCommand("CUSTOMER", phone, password, "APP", "dev-1", trust, "1.2.3.4", "req-2");
    }

    private static IdentityError code(Throwable t) {
        return ((DomainException) t).error();
    }

    @Test
    void dang_ky_kem_mat_khau_roi_dang_nhap_duoc() {
        UUID userId = register(PASSWORD);

        var result = w.auth.loginWithPassword(login("0912345678", PASSWORD));

        assertThat(result.userId()).isEqualTo(userId);
        assertThat(result.newUser()).isFalse();
        assertThat(result.tokens().accessToken()).isNotBlank();
        assertThat(w.outbox.count(Topics.LOGIN_SUCCEEDED)).isEqualTo(2);
    }

    @Test
    void mat_khau_ngan_bi_tu_choi_va_khong_mat_otp() {
        w.auth.requestLoginOtp(new RequestOtpCommand("CUSTOMER", "0912345678", "1.2.3.4"));
        String otp = w.sender.lastCode;

        assertThatThrownBy(() -> w.auth.register(new RegisterCommand("CUSTOMER", "0912345678", otp, null, "APP", "d",
                "1.2.3.4", "r", Wiring.requiredConsents(), "ngan")))
                .satisfies(e -> assertThat(code(e)).isEqualTo(IdentityError.VALIDATION_FAILED));

        // OTP chưa bị tiêu thụ nên đăng ký lại với mật khẩu hợp lệ vẫn được.
        assertThat(w.auth.register(new RegisterCommand("CUSTOMER", "0912345678", otp, null, "APP", "d", "1.2.3.4",
                "r", Wiring.requiredConsents(), PASSWORD)).newUser()).isTrue();
    }

    @Test
    void sai_mat_khau_va_so_la_deu_tra_invalid_credentials() {
        register(PASSWORD);

        assertThatThrownBy(() -> w.auth.loginWithPassword(login("0912345678", "sai-mat-khau-1")))
                .satisfies(e -> assertThat(code(e)).isEqualTo(IdentityError.INVALID_CREDENTIALS));
        assertThatThrownBy(() -> w.auth.loginWithPassword(login("0987654321", PASSWORD)))
                .satisfies(e -> assertThat(code(e)).isEqualTo(IdentityError.INVALID_CREDENTIALS));

        var failed = w.outbox.messages.stream().filter(m -> m.topic().equals(Topics.LOGIN_FAILED)).toList();
        assertThat(failed).hasSize(2);
        assertThat(failed.get(1).payload()).isInstanceOfSatisfying(LoginFailedPayload.class,
                p -> assertThat(p.userId()).isNull());
    }

    @Test
    void tai_khoan_khong_co_mat_khau_tra_invalid_credentials() {
        register(null);

        assertThatThrownBy(() -> w.auth.loginWithPassword(login("0912345678", PASSWORD)))
                .satisfies(e -> assertThat(code(e)).isEqualTo(IdentityError.INVALID_CREDENTIALS));
    }

    @Test
    void sai_nam_lan_thi_khoa_ke_ca_khi_nhap_dung() {
        UUID userId = register(PASSWORD);
        for (int i = 0; i < 5; i++) {
            assertThatThrownBy(() -> w.auth.loginWithPassword(login("0912345678", "sai-mat-khau-1")))
                    .satisfies(e -> assertThat(code(e)).isEqualTo(IdentityError.INVALID_CREDENTIALS));
        }

        assertThat(w.throttle.isLocked(userId)).isTrue();
        assertThatThrownBy(() -> w.auth.loginWithPassword(login("0912345678", PASSWORD)))
                .satisfies(e -> {
                    assertThat(code(e)).isEqualTo(IdentityError.ACCOUNT_LOCKED);
                    assertThat(((DomainException) e).retryAfterSeconds()).isNotNull();
                });
    }

    @Test
    void dang_nhap_dung_xoa_bo_dem_sai() {
        register(PASSWORD);
        for (int i = 0; i < 4; i++) {
            assertThatThrownBy(() -> w.auth.loginWithPassword(login("0912345678", "sai-mat-khau-1")));
        }
        w.auth.loginWithPassword(login("0912345678", PASSWORD));

        assertThatThrownBy(() -> w.auth.loginWithPassword(login("0912345678", "sai-mat-khau-1")));
        assertThat(w.auth.loginWithPassword(login("0912345678", PASSWORD)).tokens()).isNotNull();
    }

    @Test
    void tai_khoan_bi_vo_hieu_hoa_chi_lo_trang_thai_sau_khi_mat_khau_dung() {
        UUID userId = register(PASSWORD);
        w.accounts.disable(userId, "TEST", UUID.randomUUID());

        assertThatThrownBy(() -> w.auth.loginWithPassword(login("0912345678", "sai-mat-khau-1")))
                .satisfies(e -> assertThat(code(e)).isEqualTo(IdentityError.INVALID_CREDENTIALS));
        assertThatThrownBy(() -> w.auth.loginWithPassword(login("0912345678", PASSWORD)))
                .satisfies(e -> assertThat(code(e)).isEqualTo(IdentityError.ACCOUNT_LOCKED));
    }

    @Test
    void tham_so_bam_cu_duoc_bam_lai_khi_dang_nhap() {
        UUID userId = register(PASSWORD);
        w.hasher.version = 2;

        w.auth.loginWithPassword(login("0912345678", PASSWORD));

        assertThat(w.credentialRepository.findPassword(userId)).get().extracting(c -> c.paramsVersion()).isEqualTo(2);
    }

    @Test
    void dat_mat_khau_lan_dau_can_otp_va_thu_hoi_phien() {
        UUID userId = register(null);
        assertThat(w.sessions.listActive(userId)).hasSize(1);
        w.auth.requestLoginOtp(new RequestOtpCommand("CUSTOMER", "0912345678", "1.2.3.4"));
        w.clock.advance(java.time.Duration.ofSeconds(61));

        assertThatThrownBy(() -> w.auth.changePassword(new ChangePasswordCommand(userId, null, null, PASSWORD)))
                .satisfies(e -> assertThat(code(e)).isEqualTo(IdentityError.OTP_INVALID));
        w.auth.changePassword(new ChangePasswordCommand(userId, null, w.sender.lastCode, PASSWORD));

        assertThat(w.sessions.listActive(userId)).isEmpty();
        assertThat(w.outbox.count(Topics.CREDENTIAL_CHANGED)).isEqualTo(1);
        assertThat(w.auth.loginWithPassword(login("0912345678", PASSWORD)).tokens()).isNotNull();
    }

    @Test
    void doi_mat_khau_can_mat_khau_hien_tai() {
        UUID userId = register(PASSWORD);

        assertThatThrownBy(() -> w.auth.changePassword(new ChangePasswordCommand(userId, "khong-dung-123", null, "Mat-khau-moi-22")))
                .satisfies(e -> assertThat(code(e)).isEqualTo(IdentityError.INVALID_CREDENTIALS));
        w.auth.changePassword(new ChangePasswordCommand(userId, PASSWORD, null, "Mat-khau-moi-22"));

        assertThatThrownBy(() -> w.auth.loginWithPassword(login("0912345678", PASSWORD)));
        assertThat(w.auth.loginWithPassword(login("0912345678", "Mat-khau-moi-22")).tokens()).isNotNull();
    }

    @Test
    void sau_khi_bi_khoa_van_bi_chan_du_nhap_dung() {
        register(PASSWORD);
        for (int i = 0; i < 10; i++) {
            assertThatThrownBy(() -> w.auth.loginWithPassword(login("0912345678", "sai-mat-khau-1")));
        }

        assertThatThrownBy(() -> w.auth.loginWithPassword(login("0912345678", PASSWORD)))
                .satisfies(e -> assertThat(code(e)).isIn(IdentityError.RATE_LIMITED, IdentityError.ACCOUNT_LOCKED));
    }
}
