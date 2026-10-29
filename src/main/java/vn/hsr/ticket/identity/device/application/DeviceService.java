package vn.hsr.ticket.identity.device.application;

import static java.nio.charset.StandardCharsets.UTF_8;

import java.security.MessageDigest;
import java.security.NoSuchAlgorithmException;
import java.security.SecureRandom;
import java.time.Clock;
import java.time.Duration;
import java.time.Instant;
import java.util.Base64;
import java.util.Comparator;
import java.util.List;
import java.util.Objects;
import java.util.Set;
import java.util.UUID;
import java.util.stream.Collectors;
import vn.hsr.ticket.identity.device.api.BindDeviceKeyCommand;
import vn.hsr.ticket.identity.device.api.BoundDevice;
import vn.hsr.ticket.identity.device.api.DeviceApi;
import vn.hsr.ticket.identity.device.api.DeviceBoundPayload;
import vn.hsr.ticket.identity.device.api.DeviceChallengeView;
import vn.hsr.ticket.identity.device.api.DeviceKeyLogin;
import vn.hsr.ticket.identity.device.api.DeviceRevokedPayload;
import vn.hsr.ticket.identity.device.api.DeviceView;
import vn.hsr.ticket.identity.device.domain.DeviceChallenge;
import vn.hsr.ticket.identity.device.domain.DeviceChallengeStorePort;
import vn.hsr.ticket.identity.device.domain.DeviceKey;
import vn.hsr.ticket.identity.device.domain.DeviceKeyMessage;
import vn.hsr.ticket.identity.device.domain.DeviceKeyVerifierPort;
import vn.hsr.ticket.identity.device.domain.DeviceRepository;
import vn.hsr.ticket.identity.device.domain.UserDevice;
import vn.hsr.ticket.identity.session.api.SessionApi;
import vn.hsr.ticket.identity.shared.kernel.DomainException;
import vn.hsr.ticket.identity.shared.kernel.IdentityError;
import vn.hsr.ticket.identity.shared.kernel.Topics;
import vn.hsr.ticket.identity.shared.kernel.Ulid;
import vn.hsr.ticket.identity.shared.port.OutboxPort;
import vn.hsr.ticket.identity.shared.port.UnitOfWorkPort;

/**
 * Khoá gắn thiết bị (CLAUDE.md mục 7.3): gắn khoá EC P-256 sau khi app chứng minh giữ private key bằng chữ ký trên
 * challenge đăng ký, liệt kê và gỡ thiết bị. Mỗi thiết bị tối đa một khoá ACTIVE, mỗi người dùng tối đa
 * {@link #MAX_DEVICES} thiết bị có khoá. Module này chỉ kiểm challenge và chữ ký; điều kiện token được phép gắn khoá
 * (realm khách, {@code amr} có {@code otp}, {@code auth_time} ≤ 10 phút) và việc mở phiên khi đăng nhập bằng khoá do
 * {@code auth.application.DeviceKeyAuthService} đảm nhận. Denylist {@code sid} ghi vào Redis khi gỡ thiết bị (kể cả
 * thu hồi vì vượt giới hạn) không rollback được nếu transaction DB lỗi: các phiên đó chỉ bị chặn sớm (an toàn).
 */
public class DeviceService implements DeviceApi {

    public static final Duration CHALLENGE_TTL = Duration.ofMinutes(2);
    public static final int MAX_DEVICES = 5;
    /** Lý do thu hồi phiên khi gỡ thiết bị, thuộc CHECK {@code auth_session.revoke_reason}. */
    public static final String REVOKE_REASON = "DEVICE_REVOKED";
    static final int MAX_DEVICE_NAME = 64;
    static final int MAX_DEVICE_ID = 128;
    static final String KEY_KIND = DeviceKey.Kind.DEVICE_KEY.name();

    private static final SecureRandom RANDOM = new SecureRandom();
    private static final Base64.Encoder B64 = Base64.getUrlEncoder().withoutPadding();

    private final DeviceRepository repository;
    private final DeviceChallengeStorePort challenges;
    private final DeviceKeyVerifierPort verifier;
    private final SessionApi sessions;
    private final OutboxPort outbox;
    private final UnitOfWorkPort unitOfWork;
    private final Clock clock;

    public DeviceService(DeviceRepository repository, DeviceChallengeStorePort challenges,
                         DeviceKeyVerifierPort verifier, SessionApi sessions, OutboxPort outbox,
                         UnitOfWorkPort unitOfWork, Clock clock) {
        this.repository = repository;
        this.challenges = challenges;
        this.verifier = verifier;
        this.sessions = sessions;
        this.outbox = outbox;
        this.unitOfWork = unitOfWork;
        this.clock = clock;
    }

    @Override
    public DeviceChallengeView issueRegistrationChallenge(UUID userId, UUID sessionId) {
        Objects.requireNonNull(userId);
        Objects.requireNonNull(sessionId);
        String challengeId = random(32);
        String nonce = random(32);
        challenges.put(challengeId, new DeviceChallenge(DeviceKeyMessage.Purpose.REGISTER, userId, sessionId, null,
                nonce), CHALLENGE_TTL);
        return new DeviceChallengeView(challengeId, nonce, clock.instant().plus(CHALLENGE_TTL));
    }

    @Override
    public BoundDevice bindKey(BindDeviceKeyCommand c) {
        // Tiêu thụ challenge trước: chữ ký sai hay dữ liệu hỏng cũng làm mất challenge (chống dò).
        DeviceChallenge challenge = c.challengeId() == null ? null : challenges.take(c.challengeId()).orElse(null);
        if (challenge == null || challenge.purpose() != DeviceKeyMessage.Purpose.REGISTER
                || !Objects.equals(challenge.userId(), c.userId())
                || !Objects.equals(challenge.sessionId(), c.sessionId())) {
            throw new DomainException(IdentityError.CHALLENGE_EXPIRED);
        }
        String deviceId = c.deviceId() == null ? "" : c.deviceId().trim();
        if (deviceId.isEmpty() || deviceId.length() > MAX_DEVICE_ID || c.platform() == null) {
            throw new DomainException(IdentityError.VALIDATION_FAILED);
        }
        String deviceName = c.deviceName() == null || c.deviceName().isBlank() ? null : c.deviceName().trim();
        if (deviceName != null && deviceName.length() > MAX_DEVICE_NAME) {
            throw new DomainException(IdentityError.VALIDATION_FAILED,
                    "Tên thiết bị tối đa " + MAX_DEVICE_NAME + " ký tự");
        }
        byte[] publicKey = decode(c.publicKey());
        byte[] signature = decode(c.signature());
        byte[] message = DeviceKeyMessage.of(DeviceKeyMessage.Purpose.REGISTER, c.challengeId(), challenge.nonce());
        if (!verifier.isSupported(publicKey) || !verifier.verify(publicKey, message, signature)) {
            throw new DomainException(IdentityError.VALIDATION_FAILED);
        }
        byte[] deviceHash = sha256(deviceId);
        return unitOfWork.execute(() -> bind(c, deviceHash, deviceName, publicKey));
    }

    private BoundDevice bind(BindDeviceKeyCommand c, byte[] deviceHash, String deviceName, byte[] publicKey) {
        Instant now = clock.instant();
        UserDevice existing = repository.findDeviceByHash(c.userId(), deviceHash).orElse(null);
        List<DeviceKey> activeKeys = repository.findActiveKeys(c.userId());
        UserDevice device;
        if (existing == null) {
            device = new UserDevice(Ulid.next(clock), c.tenantId(), c.userId(), c.platform(), deviceHash, deviceName,
                    UserDevice.Status.ACTIVE, now, now);
        } else {
            device = existing.seen(c.platform(), deviceName, now);
            // Gắn lại trên cùng máy: thay khoá cũ, giữ nguyên dòng thiết bị (và các phiên của nó).
            for (DeviceKey old : activeKeys) {
                if (old.userDeviceId().equals(device.id())) {
                    repository.saveKey(old.revoked());
                    publishRevoked(c.userId(), device.id(), "REPLACED", now);
                }
            }
        }
        repository.saveDevice(device);
        enforceLimit(c.userId(), device.id(), activeKeys);

        String credentialId = random(16);
        repository.saveKey(new DeviceKey(Ulid.next(clock), c.tenantId(), c.userId(), device.id(),
                DeviceKey.Kind.DEVICE_KEY, credentialId, publicKey, DeviceKey.COSE_ES256, DeviceKey.Status.ACTIVE,
                now, null));
        outbox.append(OutboxPort.OutboxMessage.of("UserDevice", device.id().toString(), Topics.DEVICE_BOUND,
                "DeviceBound", new DeviceBoundPayload(c.userId(), device.id(), c.platform().name(), KEY_KIND, now)));
        return new BoundDevice(device.id(), credentialId);
    }

    /** Thiết bị khác đang có khoá đủ {@link #MAX_DEVICES} thì thu hồi thiết bị dùng lâu nhất (lý do LIMIT). */
    private void enforceLimit(UUID userId, UUID currentDeviceId, List<DeviceKey> activeKeys) {
        Set<UUID> keyed = activeKeys.stream().map(DeviceKey::userDeviceId).collect(Collectors.toSet());
        List<UserDevice> others = repository.findActiveDevices(userId).stream()
                .filter(d -> keyed.contains(d.id()) && !d.id().equals(currentDeviceId))
                .sorted(Comparator.comparing(UserDevice::lastSeenAt).thenComparing(UserDevice::id))
                .toList();
        for (int i = 0; i <= others.size() - MAX_DEVICES; i++) {
            revokeDevice(others.get(i), "LIMIT");
        }
    }

    @Override
    public DeviceChallengeView issueLoginChallenge(String credentialId) {
        if (credentialId == null || credentialId.isBlank()) {
            throw new DomainException(IdentityError.VALIDATION_FAILED);
        }
        // Không tra khoá ở đây: id lạ cũng nhận challenge, chỉ bước đăng nhập mới từ chối.
        String challengeId = random(32);
        String nonce = random(32);
        challenges.put(challengeId, new DeviceChallenge(DeviceKeyMessage.Purpose.LOGIN, null, null, credentialId,
                nonce), CHALLENGE_TTL);
        return new DeviceChallengeView(challengeId, nonce, clock.instant().plus(CHALLENGE_TTL));
    }

    @Override
    public DeviceKeyLogin verifyLogin(String challengeId, String credentialId, String signature) {
        // Tiêu thụ challenge trước mọi kiểm tra khác: chữ ký sai cũng làm mất challenge (chống dò).
        DeviceChallenge challenge = challengeId == null ? null : challenges.take(challengeId).orElse(null);
        if (challenge == null || challenge.purpose() != DeviceKeyMessage.Purpose.LOGIN) {
            throw new DomainException(IdentityError.CHALLENGE_EXPIRED);
        }
        if (!Objects.equals(challenge.credentialId(), credentialId)) {
            throw new DomainException(IdentityError.INVALID_CREDENTIALS);
        }
        DeviceKey key = repository.findKeyByCredentialId(credentialId).filter(DeviceKey::isActive)
                .orElseThrow(() -> new DomainException(IdentityError.INVALID_CREDENTIALS));
        UserDevice device = repository.findDevice(key.userDeviceId()).filter(UserDevice::isActive)
                .orElseThrow(() -> new DomainException(IdentityError.INVALID_CREDENTIALS));
        byte[] sig = decodeOrNull(signature);
        byte[] message = DeviceKeyMessage.of(DeviceKeyMessage.Purpose.LOGIN, challengeId, challenge.nonce());
        if (sig == null || !verifier.verify(key.publicKey(), message, sig)) {
            throw new DomainException(IdentityError.INVALID_CREDENTIALS);
        }
        Instant now = clock.instant();
        // Ghi có điều kiện ACTIVE (không ghi đè cả dòng): thiết bị bị gỡ chen giữa lúc đọc và lúc ghi thì đăng nhập
        // thất bại thay vì làm thiết bị sống lại. Gọi trong transaction của người gọi thì rollback cùng nó.
        unitOfWork.run(() -> {
            if (!repository.touchKey(key.id(), now) || !repository.touchDevice(device.id(), now)) {
                throw new DomainException(IdentityError.INVALID_CREDENTIALS);
            }
        });
        return new DeviceKeyLogin(key.userId(), key.tenantId(), device.id());
    }

    @Override
    public List<DeviceView> listActive(UUID userId) {
        Set<UUID> keyed = repository.findActiveKeys(userId).stream().map(DeviceKey::userDeviceId)
                .collect(Collectors.toSet());
        return repository.findActiveDevices(userId).stream()
                .sorted(Comparator.comparing(UserDevice::lastSeenAt).reversed())
                .map(d -> new DeviceView(d.id(), d.platform(), d.deviceName(), keyed.contains(d.id()),
                        d.firstSeenAt(), d.lastSeenAt()))
                .toList();
    }

    @Override
    public void revoke(UUID userId, UUID deviceId) {
        unitOfWork.run(() -> {
            UserDevice device = repository.findDevice(deviceId).filter(d -> d.userId().equals(userId))
                    .orElseThrow(() -> new DomainException(IdentityError.NOT_FOUND));
            if (device.isActive()) {
                revokeDevice(device, "USER");
            }
        });
    }

    /**
     * Thiết bị và khoá chuyển REVOKED, phát {@code device.revoked}, rồi thu hồi các phiên mở bằng thiết bị (denylist
     * {@code sid}). Thu hồi phiên nằm trong cùng khối: lỗi thì thiết bị chưa bị gỡ và người dùng gỡ lại được.
     */
    private void revokeDevice(UserDevice device, String reason) {
        Instant now = clock.instant();
        repository.saveDevice(device.revoked());
        repository.findActiveKeys(device.userId()).stream()
                .filter(k -> k.userDeviceId().equals(device.id()))
                .forEach(k -> repository.saveKey(k.revoked()));
        publishRevoked(device.userId(), device.id(), reason, now);
        sessions.revokeDevice(device.userId(), device.id(), REVOKE_REASON);
    }

    @Override
    public void deleteAll(UUID userId) {
        // FK auth_session.user_device_id là RESTRICT: tách phiên khỏi thiết bị trước khi xoá.
        sessions.detachDevices(userId);
        repository.deleteAll(userId);
    }

    private void publishRevoked(UUID userId, UUID deviceId, String reason, Instant at) {
        outbox.append(OutboxPort.OutboxMessage.of("UserDevice", deviceId.toString(), Topics.DEVICE_REVOKED,
                "DeviceRevoked", new DeviceRevokedPayload(userId, deviceId, reason, at)));
    }

    private static byte[] decode(String value) {
        if (value == null || value.isEmpty()) {
            throw new DomainException(IdentityError.VALIDATION_FAILED);
        }
        try {
            return Base64.getUrlDecoder().decode(value);
        } catch (IllegalArgumentException e) {
            throw new DomainException(IdentityError.VALIDATION_FAILED);
        }
    }

    /** Chữ ký hỏng ở bước đăng nhập là sai thông tin đăng nhập, không phải lỗi dữ liệu. */
    private static byte[] decodeOrNull(String value) {
        if (value == null || value.isEmpty()) {
            return null;
        }
        try {
            return Base64.getUrlDecoder().decode(value);
        } catch (IllegalArgumentException e) {
            return null;
        }
    }

    private static String random(int bytes) {
        byte[] buf = new byte[bytes];
        RANDOM.nextBytes(buf);
        return B64.encodeToString(buf);
    }

    private static byte[] sha256(String value) {
        try {
            return MessageDigest.getInstance("SHA-256").digest(value.getBytes(UTF_8));
        } catch (NoSuchAlgorithmException e) {
            throw new IllegalStateException(e);
        }
    }
}
