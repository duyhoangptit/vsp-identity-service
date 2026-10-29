package vn.hsr.ticket.identity.flow;

import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.assertThatThrownBy;

import java.time.Duration;
import java.util.ArrayList;
import java.util.List;
import java.util.UUID;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;
import vn.hsr.ticket.identity.auth.api.RegisterCommand;
import vn.hsr.ticket.identity.auth.api.RequestOtpCommand;
import vn.hsr.ticket.identity.device.api.BindDeviceKeyCommand;
import vn.hsr.ticket.identity.device.api.BoundDevice;
import vn.hsr.ticket.identity.device.api.DeviceBoundPayload;
import vn.hsr.ticket.identity.device.api.DevicePlatform;
import vn.hsr.ticket.identity.device.api.DeviceRevokedPayload;
import vn.hsr.ticket.identity.device.domain.DeviceKey;
import vn.hsr.ticket.identity.device.domain.DeviceKeyMessage;
import vn.hsr.ticket.identity.session.api.OpenSessionCommand;
import vn.hsr.ticket.identity.shared.kernel.DomainException;
import vn.hsr.ticket.identity.shared.kernel.IdentityError;
import vn.hsr.ticket.identity.shared.kernel.Topics;
import vn.hsr.ticket.identity.shared.port.OutboxPort.OutboxMessage;
import vn.hsr.ticket.identity.support.TestDeviceKeys;
import vn.hsr.ticket.identity.support.Wiring;

class DeviceBindingTest {

    private final Wiring w = new Wiring();
    private UUID userId;
    private UUID sid;

    @BeforeEach
    void dang_ky() {
        w.auth.requestLoginOtp(new RequestOtpCommand("CUSTOMER", "0912345678", "1.2.3.4"));
        var result = w.auth.register(new RegisterCommand("CUSTOMER", "0912345678", w.sender.lastCode, null, "APP",
                "dev-1", "1.2.3.4", "req-1", Wiring.requiredConsents()));
        userId = result.userId();
        sid = w.issuer.last.sessionId();
    }

    private BoundDevice bind(TestDeviceKeys.Key key, String deviceId) {
        var challenge = w.deviceService.issueRegistrationChallenge(userId, sid);
        byte[] signature = key.sign(DeviceKeyMessage.of(DeviceKeyMessage.Purpose.REGISTER, challenge.challengeId(),
                challenge.nonce()));
        return w.deviceService.bindKey(command(sid, challenge.challengeId(), deviceId, key.spkiB64(), b64(signature)));
    }

    private BindDeviceKeyCommand command(UUID sessionId, String challengeId, String deviceId, String publicKey,
                                         String signature) {
        return new BindDeviceKeyCommand(userId, 1, sessionId, challengeId, deviceId, DevicePlatform.IOS,
                "iPhone của An", publicKey, signature);
    }

    private static String b64(byte[] bytes) {
        return java.util.Base64.getUrlEncoder().withoutPadding().encodeToString(bytes);
    }

    private List<OutboxMessage> messages(String topic) {
        return w.outbox.messages.stream().filter(m -> m.topic().equals(topic)).toList();
    }

    private static void expectError(Runnable action, IdentityError error) {
        assertThatThrownBy(action::run).isInstanceOfSatisfying(DomainException.class,
                e -> assertThat(e.error()).isEqualTo(error));
    }

    @Test
    void gan_khoa_thanh_cong_phat_device_bound() {
        BoundDevice bound = bind(TestDeviceKeys.generate(), "install-1");

        assertThat(bound.credentialId()).hasSize(22).matches("[A-Za-z0-9_-]+");
        var devices = w.deviceService.listActive(userId);
        assertThat(devices).hasSize(1);
        assertThat(devices.get(0).id()).isEqualTo(bound.deviceId());
        assertThat(devices.get(0).hasDeviceKey()).isTrue();
        assertThat(devices.get(0).platform()).isEqualTo(DevicePlatform.IOS);
        var events = messages(Topics.DEVICE_BOUND);
        assertThat(events).hasSize(1);
        var payload = (DeviceBoundPayload) events.get(0).payload();
        assertThat(payload.userId()).isEqualTo(userId);
        assertThat(payload.deviceId()).isEqualTo(bound.deviceId());
        assertThat(payload.keyKind()).isEqualTo("DEVICE_KEY");
        assertThat(payload.toString()).doesNotContain("iPhone");
    }

    @Test
    void chu_ky_sai_khi_gan_bi_tu_choi() {
        var key = TestDeviceKeys.generate();
        var challenge = w.deviceService.issueRegistrationChallenge(userId, sid);
        byte[] wrong = key.sign(DeviceKeyMessage.of(DeviceKeyMessage.Purpose.REGISTER, challenge.challengeId(),
                "nonce-khac"));

        expectError(() -> w.deviceService.bindKey(command(sid, challenge.challengeId(), "install-1", key.spkiB64(),
                b64(wrong))), IdentityError.VALIDATION_FAILED);

        assertThat(w.deviceRepository.devicesOf(userId)).isEmpty();
        assertThat(w.deviceRepository.keysOf(userId)).isEmpty();
        assertThat(w.outbox.count(Topics.DEVICE_BOUND)).isZero();
    }

    @Test
    void khoa_khong_ho_tro_bi_tu_choi() {
        var key = TestDeviceKeys.generate("secp384r1");
        expectError(() -> bind(key, "install-1"), IdentityError.VALIDATION_FAILED);
        assertThat(w.deviceRepository.devicesOf(userId)).isEmpty();
    }

    @Test
    void base64_hong_bi_tu_choi() {
        var challenge = w.deviceService.issueRegistrationChallenge(userId, sid);
        expectError(() -> w.deviceService.bindKey(command(sid, challenge.challengeId(), "install-1", "***",
                "***")), IdentityError.VALIDATION_FAILED);
    }

    @Test
    void challenge_dang_ky_cua_phien_khac_bi_tu_choi() {
        var key = TestDeviceKeys.generate();
        var challenge = w.deviceService.issueRegistrationChallenge(userId, sid);
        byte[] signature = key.sign(DeviceKeyMessage.of(DeviceKeyMessage.Purpose.REGISTER, challenge.challengeId(),
                challenge.nonce()));
        UUID otherSid = UUID.randomUUID();

        expectError(() -> w.deviceService.bindKey(command(otherSid, challenge.challengeId(), "install-1",
                key.spkiB64(), b64(signature))), IdentityError.CHALLENGE_EXPIRED);
        // Challenge đã bị tiêu thụ: dùng lại với đúng phiên cũng không được.
        expectError(() -> w.deviceService.bindKey(command(sid, challenge.challengeId(), "install-1",
                key.spkiB64(), b64(signature))), IdentityError.CHALLENGE_EXPIRED);
    }

    @Test
    void gan_lai_tren_cung_thiet_bi_thay_khoa_cu() {
        BoundDevice first = bind(TestDeviceKeys.generate(), "install-1");
        BoundDevice second = bind(TestDeviceKeys.generate(), "install-1");

        assertThat(w.deviceService.listActive(userId)).hasSize(1);
        assertThat(second.deviceId()).isEqualTo(first.deviceId());
        assertThat(second.credentialId()).isNotEqualTo(first.credentialId());
        assertThat(w.deviceRepository.findKeyByCredentialId(first.credentialId()).map(DeviceKey::status))
                .contains(DeviceKey.Status.REVOKED);
        assertThat(w.deviceRepository.findKeyByCredentialId(second.credentialId()).map(DeviceKey::status))
                .contains(DeviceKey.Status.ACTIVE);
        var revoked = messages(Topics.DEVICE_REVOKED);
        assertThat(revoked).hasSize(1);
        var payload = (DeviceRevokedPayload) revoked.get(0).payload();
        assertThat(payload.reason()).isEqualTo("REPLACED");
        assertThat(payload.deviceId()).isEqualTo(first.deviceId());
    }

    @Test
    void qua_5_thiet_bi_thu_hoi_thiet_bi_cu_nhat() {
        List<BoundDevice> bound = new ArrayList<>();
        UUID firstDeviceSid = null;
        for (int i = 1; i <= 6; i++) {
            if (i == 6) {
                // Phiên mở bằng thiết bị cũ nhất phải bị chặn khi thiết bị đó bị thu hồi vì vượt giới hạn.
                firstDeviceSid = w.sessions.open(new OpenSessionCommand(userId, 1, "APP", "install-1",
                        List.of("devkey"), 2, Duration.ofDays(30), null, bound.get(0).deviceId())).id();
            }
            bound.add(bind(TestDeviceKeys.generate(), "install-" + i));
            w.clock.advance(Duration.ofMinutes(1));
        }
        assertThat(w.denylist.isSessionDenied(firstDeviceSid)).isTrue();
        assertThat(w.denylist.isSessionDenied(sid)).isFalse();

        var active = w.deviceService.listActive(userId);
        assertThat(active).hasSize(5);
        assertThat(active).extracting(d -> d.id()).doesNotContain(bound.get(0).deviceId());
        var revoked = messages(Topics.DEVICE_REVOKED);
        assertThat(revoked).hasSize(1);
        var payload = (DeviceRevokedPayload) revoked.get(0).payload();
        assertThat(payload.reason()).isEqualTo("LIMIT");
        assertThat(payload.deviceId()).isEqualTo(bound.get(0).deviceId());
    }

    @Test
    void go_thiet_bi_thu_hoi_phien_cua_thiet_bi_do() {
        BoundDevice bound = bind(TestDeviceKeys.generate(), "install-1");
        UUID deviceSid = w.sessions.open(new OpenSessionCommand(userId, 1, "APP", "install-1", List.of("devkey"), 2,
                Duration.ofDays(30), null, bound.deviceId())).id();

        w.deviceService.revoke(userId, bound.deviceId());

        assertThat(w.denylist.isSessionDenied(deviceSid)).isTrue();
        assertThat(w.denylist.isSessionDenied(sid)).isFalse();
        assertThat(w.sessions.findActive(sid)).isPresent();
        assertThat(w.deviceService.listActive(userId)).isEmpty();
        var revoked = messages(Topics.DEVICE_REVOKED);
        assertThat(revoked).hasSize(1);
        assertThat(((DeviceRevokedPayload) revoked.get(0).payload()).reason()).isEqualTo("USER");
    }

    @Test
    void go_thiet_bi_cua_nguoi_khac_tra_404() {
        BoundDevice bound = bind(TestDeviceKeys.generate(), "install-1");
        expectError(() -> w.deviceService.revoke(UUID.randomUUID(), bound.deviceId()), IdentityError.NOT_FOUND);
        expectError(() -> w.deviceService.revoke(userId, UUID.randomUUID()), IdentityError.NOT_FOUND);
        assertThat(w.deviceService.listActive(userId)).hasSize(1);
    }

    @Test
    void xoa_het_thiet_bi_va_khoa() {
        BoundDevice bound = bind(TestDeviceKeys.generate(), "install-1");
        UUID deviceSid = w.sessions.open(new OpenSessionCommand(userId, 1, "APP", "install-1", List.of("devkey"), 2,
                Duration.ofDays(30), null, bound.deviceId())).id();

        w.deviceService.deleteAll(userId);

        assertThat(w.deviceService.listActive(userId)).isEmpty();
        assertThat(w.deviceRepository.devicesOf(userId)).isEmpty();
        assertThat(w.deviceRepository.keysOf(userId)).isEmpty();
        var session = w.sessions.findActive(deviceSid);
        assertThat(session).isPresent();
        assertThat(session.get().userDeviceId()).isNull();
        w.deviceService.deleteAll(userId);
    }
}
