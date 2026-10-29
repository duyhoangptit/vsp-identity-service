package vn.hsr.ticket.identity.flow;

import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.assertThatThrownBy;

import java.time.Duration;
import java.util.UUID;
import org.junit.jupiter.api.Test;
import vn.hsr.ticket.identity.account.api.AccountErasureApi.ErasureOutcome;
import vn.hsr.ticket.identity.account.api.UserErasedPayload;
import vn.hsr.ticket.identity.account.domain.AccountStatus;
import vn.hsr.ticket.identity.auth.api.OtpLoginCommand;
import vn.hsr.ticket.identity.auth.api.PasswordLoginCommand;
import vn.hsr.ticket.identity.auth.api.RegisterCommand;
import vn.hsr.ticket.identity.auth.api.RequestOtpCommand;
import vn.hsr.ticket.identity.device.api.DevicePlatform;
import vn.hsr.ticket.identity.device.api.BindDeviceKeyCommand;
import vn.hsr.ticket.identity.device.domain.DeviceKeyMessage;
import vn.hsr.ticket.identity.session.api.SessionRevokedPayload;
import vn.hsr.ticket.identity.shared.kernel.DomainException;
import vn.hsr.ticket.identity.shared.kernel.IdentityError;
import vn.hsr.ticket.identity.shared.kernel.Topics;
import vn.hsr.ticket.identity.support.TestDeviceKeys;
import vn.hsr.ticket.identity.support.Wiring;

class AccountErasureTest {

    private static final String PHONE = "0912345678";
    private static final String PASSWORD = "Mat-khau-dai-1";

    private final Wiring w = new Wiring();

    private UUID register() {
        w.auth.requestLoginOtp(new RequestOtpCommand("CUSTOMER", PHONE, "1.2.3.4"));
        UUID id = w.auth.register(new RegisterCommand("CUSTOMER", PHONE, w.sender.lastCode, null, "APP", "dev-1",
                "1.2.3.4", "req-1", Wiring.requiredConsents(), PASSWORD)).userId();
        w.clock.advance(Duration.ofMinutes(2));
        return id;
    }

    /** Gắn một khoá thiết bị cho người dùng đang đăng nhập (phiên vừa mở lúc đăng ký). */
    private void ganKhoa(UUID userId) {
        UUID sid = w.issuer.last.sessionId();
        var key = TestDeviceKeys.generate();
        var challenge = w.deviceService.issueRegistrationChallenge(userId, sid);
        byte[] signature = key.sign(DeviceKeyMessage.of(DeviceKeyMessage.Purpose.REGISTER, challenge.challengeId(),
                challenge.nonce()));
        w.deviceService.bindKey(new BindDeviceKeyCommand(userId, 1, sid, challenge.challengeId(), "install-1",
                DevicePlatform.IOS, "iPhone của An", key.spkiB64(),
                java.util.Base64.getUrlEncoder().withoutPadding().encodeToString(signature)));
    }

    private static IdentityError code(Throwable t) {
        return ((DomainException) t).error();
    }

    @Test
    void xoa_du_lieu_an_danh_dinh_danh_xoa_mat_khau_va_thu_hoi_moi_phien() {
        UUID userId = register();
        w.federation.link("CUSTOMER", userId, "GOOGLE", "https://accounts.google.com", "sub-1");

        assertThat(w.erasure.erase(userId)).isEqualTo(ErasureOutcome.ERASED);

        var account = w.accountRepository.findById(userId).orElseThrow();
        assertThat(account.status()).isEqualTo(AccountStatus.DELETED);
        assertThat(account.identifiers()).allSatisfy(i -> {
            assertThat(i.valueHash()).isNull();
            assertThat(i.valueEnc()).isNull();
        });
        assertThat(w.credentialRepository.findPassword(userId)).isEmpty();
        assertThat(w.federation.linksByUser).doesNotContainKey(userId);
        assertThat(w.sessions.listActive(userId)).isEmpty();
        assertThat(w.denylist.users.get(userId)).isEqualTo(w.clock.instant());
        assertThat(w.outbox.messages).filteredOn(m -> m.topic().equals(Topics.SESSION_REVOKED))
                .extracting(m -> ((SessionRevokedPayload) m.payload()).reason()).containsOnly("ACCOUNT_DELETED");
        assertThat(w.outbox.messages).filteredOn(m -> m.topic().equals(Topics.USER_ERASED)).singleElement()
                .satisfies(m -> assertThat(m.payload()).isEqualTo(new UserErasedPayload(userId, w.clock.instant())));
    }

    @Test
    void sau_khi_xoa_khong_dang_nhap_duoc_va_so_dien_thoai_duoc_giai_phong() {
        UUID userId = register();
        w.erasure.erase(userId);

        assertThatThrownBy(() -> w.auth.loginWithPassword(new PasswordLoginCommand("CUSTOMER", PHONE, PASSWORD, "APP",
                "dev-1", null, "1.2.3.4", null))).satisfies(e -> assertThat(code(e)).isEqualTo(IdentityError.INVALID_CREDENTIALS));
        // SĐT không còn gắn với tài khoản cũ: đăng nhập OTP nhận vé đăng ký tài khoản mới.
        w.auth.requestLoginOtp(new RequestOtpCommand("CUSTOMER", PHONE, "1.2.3.4"));
        assertThatThrownBy(() -> w.auth.loginWithOtp(new OtpLoginCommand("CUSTOMER", PHONE, w.sender.lastCode, "APP",
                "dev-1", "1.2.3.4", null))).satisfies(e -> assertThat(code(e)).isEqualTo(IdentityError.ACCOUNT_NOT_REGISTERED));
    }

    @Test
    void xoa_lai_lan_hai_khong_lam_gi_va_khong_phat_them_su_kien() {
        UUID userId = register();
        w.erasure.erase(userId);

        assertThat(w.erasure.erase(userId)).isEqualTo(ErasureOutcome.ALREADY_ERASED);

        assertThat(w.outbox.count(Topics.USER_ERASED)).isOne();
    }

    @Test
    void nguoi_dung_khong_ton_tai_thi_bo_qua() {
        assertThat(w.erasure.erase(UUID.randomUUID())).isEqualTo(ErasureOutcome.NOT_FOUND);

        assertThat(w.outbox.count(Topics.USER_ERASED)).isZero();
    }

    @Test
    void xoa_du_lieu_xoa_thiet_bi_va_khoa() {
        UUID userId = register();
        ganKhoa(userId);
        assertThat(w.deviceRepository.keysOf(userId)).hasSize(1);

        w.erasure.erase(userId);

        assertThat(w.deviceService.listActive(userId)).isEmpty();
        assertThat(w.deviceRepository.devicesOf(userId)).isEmpty();
        assertThat(w.deviceRepository.keysOf(userId)).isEmpty();
    }

    @Test
    void xoa_du_lieu_loi_thiet_bi_thi_rollback_het() {
        UUID userId = register();
        ganKhoa(userId);
        w.deviceRepository.failOnDelete();

        assertThatThrownBy(() -> w.erasure.erase(userId)).isInstanceOf(IllegalStateException.class);

        assertThat(w.accountRepository.findById(userId).orElseThrow().status()).isEqualTo(AccountStatus.ACTIVE);
        assertThat(w.sessions.listActive(userId)).isNotEmpty();
        assertThat(w.outbox.count(Topics.USER_ERASED)).isZero();
        assertThat(w.deviceRepository.keysOf(userId)).hasSize(1);
    }
}
