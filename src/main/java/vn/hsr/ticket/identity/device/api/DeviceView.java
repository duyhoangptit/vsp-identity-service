package vn.hsr.ticket.identity.device.api;

import java.time.Instant;
import java.util.UUID;

/** Một dòng của màn "Thiết bị của tôi". */
public record DeviceView(UUID id, DevicePlatform platform, String deviceName, boolean hasDeviceKey,
                         Instant firstSeenAt, Instant lastSeenAt) {
}
