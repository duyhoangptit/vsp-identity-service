package vn.hsr.ticket.identity.device.api;

import java.time.Instant;

/** Challenge app phải ký bằng khoá thiết bị: thông điệp {@code DeviceKeyMessage.of(purpose, challengeId, nonce)}. */
public record DeviceChallengeView(String challengeId, String nonce, Instant expiresAt) {
}
