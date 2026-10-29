package vn.hsr.ticket.identity.device.api;

import java.util.UUID;

/** Kết quả gắn khoá: {@code credentialId} do server sinh (16 byte, base64url), app gửi lại khi đăng nhập. */
public record BoundDevice(UUID deviceId, String credentialId) {
}
