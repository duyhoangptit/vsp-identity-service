package vn.hsr.ticket.identity.device.api;

import java.time.Instant;
import java.util.UUID;

/**
 * Payload {@code identity.device.revoked.v1}. {@code reason}: {@code USER} (người dùng gỡ), {@code LIMIT} (vượt số
 * thiết bị tối đa, thu hồi thiết bị cũ nhất), {@code REPLACED} (khoá cũ bị thay trên cùng thiết bị; thiết bị vẫn
 * ACTIVE).
 */
public record DeviceRevokedPayload(UUID userId, UUID deviceId, String reason, Instant revokedAt) {
}
