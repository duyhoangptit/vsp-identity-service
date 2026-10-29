package vn.hsr.ticket.identity.flow;

import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.assertThatThrownBy;

import java.time.Duration;
import java.time.Instant;
import java.util.Base64;
import java.util.List;
import java.util.UUID;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;
import vn.hsr.ticket.identity.auth.api.AuthResult;
import vn.hsr.ticket.identity.auth.api.DeviceKeyBindCommand;
import vn.hsr.ticket.identity.auth.api.DeviceKeyLoginCommand;
import vn.hsr.ticket.identity.auth.api.LoginSucceededPayload;
import vn.hsr.ticket.identity.auth.api.RegisterCommand;
import vn.hsr.ticket.identity.auth.api.RequestOtpCommand;
import vn.hsr.ticket.identity.device.api.BoundDevice;
import vn.hsr.ticket.identity.device.api.DeviceChallengeView;
import vn.hsr.ticket.identity.device.api.DevicePlatform;
import vn.hsr.ticket.identity.device.domain.DeviceKeyMessage;
import vn.hsr.ticket.identity.shared.kernel.DomainException;
import vn.hsr.ticket.identity.shared.kernel.IdentityError;
import vn.hsr.ticket.identity.shared.kernel.Topics;
import vn.hsr.ticket.identity.support.TestDeviceKeys;
import vn.hsr.ticket.identity.support.Wiring;

class DeviceKeyLoginTest {

    private static final String IP = "5.6.7.8";

    private final Wiring w = new Wiring();
    private UUID userId;
    private UUID sid;
    private Instant authTime;

    @BeforeEach
    void dang_ky() {
        w.auth.requestLoginOtp(new RequestOtpCommand("CUSTOMER", "0912345678", "1.2.3.4"));
        var result = w.auth.register(new RegisterCommand("CUSTOMER", "0912345678", w.sender.lastCode, null, "APP",
                "dev-1", "1.2.3.4", "req-1", Wiring.requiredConsents()));
        userId = result.userId();
        sid = w.issuer.last.sessionId();
        authTime = w.clock.instant();
    }

    private DeviceKeyBindCommand.Caller caller(List<String> amr, Instant at, String scope) {
        return new DeviceKeyBindCommand.Caller(userId, sid, "CUSTOMER", amr, at, scope);
    }

    private DeviceKeyBindCommand.Caller caller() {
        return caller(List.of("otp"), authTime, null);
    }

    private BoundDevice bind(TestDeviceKeys.Key key, String deviceId) {
        DeviceChallengeView challenge = w.deviceKeyAuth.registrationChallenge(caller());
        byte[] signature = key.sign(DeviceKeyMessage.of(DeviceKeyMessage.Purpose.REGISTER, challenge.challengeId(),
                challenge.nonce()));
        return w.deviceKeyAuth.bind(new DeviceKeyBindCommand(caller(), challenge.challengeId(), deviceId,
                DevicePlatform.IOS, "iPhone", key.spkiB64(), b64(signature)));
    }

    private String signLogin(TestDeviceKeys.Key key, DeviceChallengeView challenge) {
        return b64(key.sign(DeviceKeyMessage.of(DeviceKeyMessage.Purpose.LOGIN, challenge.challengeId(),
                challenge.nonce())));
    }

    private AuthResult login(String challengeId, String credentialId, String signature) {
        return w.deviceKeyAuth.login(new DeviceKeyLoginCommand("CUSTOMER", challengeId, credentialId, signature,
                "APP", IP, "req-2"));
    }

    private static String b64(byte[] bytes) {
        return Base64.getUrlEncoder().withoutPadding().encodeToString(bytes);
    }

    private static void expectError(Runnable action, IdentityError error) {
        assertThatThrownBy(action::run).isInstanceOfSatisfying(DomainException.class,
                e -> assertThat(e.error()).isEqualTo(error));
    }

    @Test
    void dang_nhap_bang_khoa_thiet_bi_cap_token_devkey() {
        var key = TestDeviceKeys.generate();
        BoundDevice bound = bind(key, "install-1");
        long before = w.outbox.count(Topics.LOGIN_SUCCEEDED);

        var challenge = w.deviceKeyAuth.loginChallenge(bound.credentialId(), IP);
        AuthResult result = login(challenge.challengeId(), bound.credentialId(), signLogin(key, challenge));

        assertThat(result.userId()).isEqualTo(userId);
        assertThat(result.tokens()).isNotNull();
        assertThat(result.deviceTrustToken()).isNull();
        assertThat(w.issuer.last.amr()).containsExactly("devkey");
        assertThat(w.issuer.last.acr()).isEqualTo("2");
        var session = w.sessionRepository.findById(w.issuer.last.sessionId()).orElseThrow();
        assertThat(session.authLevel()).isEqualTo(2);
        assertThat(session.userDeviceId()).isEqualTo(bound.deviceId());
        var events = w.outbox.messages.stream().filter(m -> m.topic().equals(Topics.LOGIN_SUCCEEDED)).toList();
        assertThat(events).hasSize((int) before + 1);
        assertThat(((LoginSucceededPayload) events.get(events.size() - 1).payload()).method()).isEqualTo("devkey");
        assertThat(w.deviceRepository.keysOf(userId).get(0).lastUsedAt()).isEqualTo(w.clock.instant());
        assertThat(w.deviceRepository.findDevice(bound.deviceId()).orElseThrow().lastSeenAt())
                .isEqualTo(w.clock.instant());
    }

    @Test
    void thiet_bi_bi_go_giua_doc_va_ghi_khong_song_lai() {
        var key = TestDeviceKeys.generate();
        BoundDevice bound = bind(key, "install-1");
        var challenge = w.deviceKeyAuth.loginChallenge(bound.credentialId(), IP);
        // Người dùng gỡ thiết bị ngay sau khi verifyLogin đọc khoá ACTIVE, trước khi ghi "đã dùng".
        w.deviceRepository.beforeTouch(() -> w.deviceService.revoke(userId, bound.deviceId()));

        expectError(() -> login(challenge.challengeId(), bound.credentialId(), signLogin(key, challenge)),
                IdentityError.INVALID_CREDENTIALS);

        assertThat(w.deviceService.listActive(userId)).isEmpty();
        assertThat(w.deviceRepository.findDevice(bound.deviceId()).orElseThrow().isActive()).isFalse();
        assertThat(w.deviceRepository.findKeyByCredentialId(bound.credentialId()).orElseThrow().isActive()).isFalse();
    }

    @Test
    void dang_nhap_realm_nhan_vien_bang_khoa_khach_bi_tu_choi() {
        var key = TestDeviceKeys.generate();
        BoundDevice bound = bind(key, "install-1");
        var challenge = w.deviceKeyAuth.loginChallenge(bound.credentialId(), IP);

        expectError(() -> w.deviceKeyAuth.login(new DeviceKeyLoginCommand("STAFF", challenge.challengeId(),
                bound.credentialId(), signLogin(key, challenge), "APP", IP, "req-2")),
                IdentityError.INVALID_CREDENTIALS);
        assertThat(w.deviceRepository.keysOf(userId).get(0).lastUsedAt()).isNull();
    }

    @Test
    void chu_ky_challenge_dang_ky_khong_dung_de_dang_nhap() {
        var key = TestDeviceKeys.generate();
        BoundDevice bound = bind(key, "install-1");

        var challenge = w.deviceKeyAuth.loginChallenge(bound.credentialId(), IP);
        String registerSignature = b64(key.sign(DeviceKeyMessage.of(DeviceKeyMessage.Purpose.REGISTER,
                challenge.challengeId(), challenge.nonce())));

        expectError(() -> login(challenge.challengeId(), bound.credentialId(), registerSignature),
                IdentityError.INVALID_CREDENTIALS);
    }

    @Test
    void challenge_dung_mot_lan_ke_ca_khi_chu_ky_sai() {
        var key = TestDeviceKeys.generate();
        BoundDevice bound = bind(key, "install-1");
        var challenge = w.deviceKeyAuth.loginChallenge(bound.credentialId(), IP);
        String wrong = b64(TestDeviceKeys.generate().sign(DeviceKeyMessage.of(DeviceKeyMessage.Purpose.LOGIN,
                challenge.challengeId(), challenge.nonce())));

        expectError(() -> login(challenge.challengeId(), bound.credentialId(), wrong),
                IdentityError.INVALID_CREDENTIALS);
        expectError(() -> login(challenge.challengeId(), bound.credentialId(), signLogin(key, challenge)),
                IdentityError.CHALLENGE_EXPIRED);
    }

    @Test
    void challenge_gan_voi_credential_id() {
        var keyA = TestDeviceKeys.generate();
        var keyB = TestDeviceKeys.generate();
        BoundDevice a = bind(keyA, "install-a");
        BoundDevice b = bind(keyB, "install-b");

        var challenge = w.deviceKeyAuth.loginChallenge(a.credentialId(), IP);

        expectError(() -> login(challenge.challengeId(), b.credentialId(), signLogin(keyB, challenge)),
                IdentityError.INVALID_CREDENTIALS);
    }

    @Test
    void challenge_het_han_sau_2_phut() {
        var key = TestDeviceKeys.generate();
        BoundDevice bound = bind(key, "install-1");
        var challenge = w.deviceKeyAuth.loginChallenge(bound.credentialId(), IP);

        w.clock.advance(Duration.ofSeconds(121));

        expectError(() -> login(challenge.challengeId(), bound.credentialId(), signLogin(key, challenge)),
                IdentityError.CHALLENGE_EXPIRED);
    }

    @Test
    void credential_id_la_van_nhan_challenge() {
        var key = TestDeviceKeys.generate();
        var challenge = w.deviceKeyAuth.loginChallenge("khong-ton-tai", IP);

        assertThat(challenge.challengeId()).isNotBlank();
        assertThat(challenge.nonce()).isNotBlank();
        expectError(() -> login(challenge.challengeId(), "khong-ton-tai", signLogin(key, challenge)),
                IdentityError.INVALID_CREDENTIALS);
    }

    @Test
    void thiet_bi_da_go_khong_dang_nhap_duoc() {
        var key = TestDeviceKeys.generate();
        BoundDevice bound = bind(key, "install-1");
        w.deviceService.revoke(userId, bound.deviceId());

        var challenge = w.deviceKeyAuth.loginChallenge(bound.credentialId(), IP);

        expectError(() -> login(challenge.challengeId(), bound.credentialId(), signLogin(key, challenge)),
                IdentityError.INVALID_CREDENTIALS);
    }

    @Test
    void tai_khoan_bi_khoa_tra_4231_sau_chu_ky_dung() {
        var key = TestDeviceKeys.generate();
        BoundDevice bound = bind(key, "install-1");
        w.accounts.disable(userId, "TEST", UUID.randomUUID());

        var challenge = w.deviceKeyAuth.loginChallenge(bound.credentialId(), IP);

        expectError(() -> login(challenge.challengeId(), bound.credentialId(), signLogin(key, challenge)),
                IdentityError.ACCOUNT_LOCKED);
        // Đăng nhập không thành thì không ghi dấu "đã dùng" lên khoá và thiết bị.
        assertThat(w.deviceRepository.keysOf(userId).get(0).lastUsedAt()).isNull();
    }

    @Test
    void gan_khoa_can_xac_thuc_gan_day() {
        w.clock.advance(Duration.ofMinutes(11));
        var key = TestDeviceKeys.generate();

        expectError(() -> w.deviceKeyAuth.registrationChallenge(caller()), IdentityError.REAUTH_REQUIRED);
        expectError(() -> w.deviceKeyAuth.registrationChallenge(caller(List.of("otp"), null, null)),
                IdentityError.REAUTH_REQUIRED);
        expectError(() -> w.deviceKeyAuth.bind(new DeviceKeyBindCommand(caller(), "bat-ky", "install-1",
                DevicePlatform.IOS, null, key.spkiB64(), "AA")), IdentityError.REAUTH_REQUIRED);
        assertThat(w.deviceRepository.devicesOf(userId)).isEmpty();
    }

    @Test
    void gan_khoa_can_otp_va_phien_day_du() {
        expectError(() -> w.deviceKeyAuth.registrationChallenge(caller(List.of("pwd"), authTime, null)),
                IdentityError.FORBIDDEN);
        expectError(() -> w.deviceKeyAuth.registrationChallenge(caller(List.of("otp"), authTime, "booking:self")),
                IdentityError.FORBIDDEN);
        var key = TestDeviceKeys.generate();
        expectError(() -> w.deviceKeyAuth.bind(new DeviceKeyBindCommand(caller(List.of("pwd"), authTime, null),
                "bat-ky", "install-1", DevicePlatform.IOS, null, key.spkiB64(), "AA")), IdentityError.FORBIDDEN);
        // Token realm nhân viên (đủ otp, xác thực gần đây, không scope) cũng không được gắn khoá.
        var staff = new DeviceKeyBindCommand.Caller(userId, sid, "STAFF", List.of("otp"), authTime, null);
        expectError(() -> w.deviceKeyAuth.registrationChallenge(staff), IdentityError.FORBIDDEN);
        expectError(() -> w.deviceKeyAuth.bind(new DeviceKeyBindCommand(staff, "bat-ky", "install-1",
                DevicePlatform.IOS, null, key.spkiB64(), "AA")), IdentityError.FORBIDDEN);
        assertThat(w.deviceRepository.devicesOf(userId)).isEmpty();
    }

    @Test
    void vuot_rate_limit_theo_ip() {
        for (int i = 0; i < 30; i++) {
            w.deviceKeyAuth.loginChallenge("cred-" + i, IP);
        }

        // Lần thứ 31 (dùng chung khoá với /challenge) bị chặn.
        expectError(() -> login("bat-ky", "cred-0", "AA"), IdentityError.RATE_LIMITED);
        expectError(() -> w.deviceKeyAuth.loginChallenge("cred-x", IP), IdentityError.RATE_LIMITED);
    }
}
