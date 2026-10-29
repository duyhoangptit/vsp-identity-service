package vn.hsr.ticket.identity.device.domain;

import java.time.Instant;
import java.util.List;
import java.util.Optional;
import java.util.UUID;

/** Lưu thiết bị và khoá. Ghi luôn chạy trong {@code UnitOfWorkPort} của use case. */
public interface DeviceRepository {

    Optional<UserDevice> findDevice(UUID deviceId);

    /** Thiết bị của người dùng theo băm id cài đặt (mọi trạng thái), khớp {@code uq_user_device_user_id_device_hash}. */
    Optional<UserDevice> findDeviceByHash(UUID userId, byte[] deviceHash);

    List<UserDevice> findActiveDevices(UUID userId);

    /** Thêm hoặc cập nhật theo {@code id}. */
    void saveDevice(UserDevice device);

    /** Khoá ACTIVE của người dùng (mọi thiết bị). */
    List<DeviceKey> findActiveKeys(UUID userId);

    /** Tra khoá theo {@code credentialId} app gửi khi đăng nhập (mọi trạng thái). */
    Optional<DeviceKey> findKeyByCredentialId(String credentialId);

    /** Thêm hoặc cập nhật theo {@code id}. */
    void saveKey(DeviceKey key);

    /**
     * Ghi lần dùng khoá (chỉ tiến lên) nếu khoá còn ACTIVE. Không ghi đè cả dòng như {@link #saveKey}: lượt gỡ thiết bị
     * chen giữa lúc đọc và lúc ghi không bị đưa ngược về ACTIVE. Trả {@code false} nếu khoá không còn ACTIVE.
     */
    boolean touchKey(UUID keyId, Instant at);

    /** Như {@link #touchKey} cho {@code last_seen_at} của thiết bị. */
    boolean touchDevice(UUID deviceId, Instant at);

    /** Xoá thật mọi khoá rồi mọi thiết bị của người dùng (NĐ13). Idempotent. */
    void deleteAll(UUID userId);
}
