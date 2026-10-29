package vn.hsr.ticket.identity.device.domain;

import java.time.Instant;
import java.util.UUID;
import vn.hsr.ticket.identity.device.api.DevicePlatform;

/**
 * Thiết bị của người dùng ({@code identity.user_device}). {@code deviceHash} là SHA-256 của id cài đặt app, duy nhất
 * theo người dùng. Gỡ thiết bị chỉ đổi trạng thái, gắn lại trên cùng máy dùng lại dòng cũ.
 */
public record UserDevice(UUID id, int tenantId, UUID userId, DevicePlatform platform, byte[] deviceHash,
                         String deviceName, Status status, Instant firstSeenAt, Instant lastSeenAt) {

    public enum Status { ACTIVE, REVOKED }

    public boolean isActive() {
        return status == Status.ACTIVE;
    }

    /** Thiết bị vừa được dùng để gắn khoá: kích hoạt lại nếu đã gỡ, cập nhật nền tảng, tên và lần dùng gần nhất. */
    public UserDevice seen(DevicePlatform newPlatform, String newName, Instant at) {
        return new UserDevice(id, tenantId, userId, newPlatform, deviceHash, newName, Status.ACTIVE, firstSeenAt, at);
    }

    /** Thiết bị vừa đăng nhập bằng khoá: chỉ đẩy lần dùng gần nhất. */
    public UserDevice touched(Instant at) {
        return new UserDevice(id, tenantId, userId, platform, deviceHash, deviceName, status, firstSeenAt, at);
    }

    public UserDevice revoked() {
        return new UserDevice(id, tenantId, userId, platform, deviceHash, deviceName, Status.REVOKED, firstSeenAt,
                lastSeenAt);
    }

    /** Không in tên thiết bị (do người dùng đặt, có thể chứa họ tên). */
    @Override
    public String toString() {
        return "UserDevice[id=" + id + ", userId=" + userId + ", platform=" + platform + ", status=" + status + "]";
    }
}
