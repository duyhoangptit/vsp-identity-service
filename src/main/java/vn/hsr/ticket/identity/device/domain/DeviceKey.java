package vn.hsr.ticket.identity.device.domain;

import java.time.Instant;
import java.util.UUID;

/**
 * Khoá công khai gắn với thiết bị ({@code identity.credential_key}). {@code credentialId} là base64url không padding
 * của 16 byte do server sinh (DB lưu bytea). Mỗi thiết bị có tối đa một khoá {@code DEVICE_KEY} ACTIVE.
 */
public record DeviceKey(UUID id, int tenantId, UUID userId, UUID userDeviceId, Kind kind, String credentialId,
                        byte[] publicKey, int coseAlg, Status status, Instant createdAt, Instant lastUsedAt) {

    /** ES256 theo bảng COSE: thuật toán duy nhất được chấp nhận. */
    public static final int COSE_ES256 = -7;

    /** {@code WEBAUTHN} (passkey) làm ở plan riêng. */
    public enum Kind { WEBAUTHN, DEVICE_KEY }

    public enum Status { ACTIVE, REVOKED }

    public boolean isActive() {
        return status == Status.ACTIVE;
    }

    public DeviceKey used(Instant at) {
        return new DeviceKey(id, tenantId, userId, userDeviceId, kind, credentialId, publicKey, coseAlg, status,
                createdAt, at);
    }

    public DeviceKey revoked() {
        return new DeviceKey(id, tenantId, userId, userDeviceId, kind, credentialId, publicKey, coseAlg,
                Status.REVOKED, createdAt, lastUsedAt);
    }

    @Override
    public String toString() {
        return "DeviceKey[id=" + id + ", userDeviceId=" + userDeviceId + ", kind=" + kind + ", status=" + status + "]";
    }
}
