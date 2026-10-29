package vn.hsr.ticket.identity.device.api;

import java.time.Instant;
import java.util.UUID;

/** Payload {@code identity.device.bound.v1}. Không chứa tên thiết bị hay public key. */
public record DeviceBoundPayload(UUID userId, UUID deviceId, String platform, String keyKind, Instant boundAt) {
}
