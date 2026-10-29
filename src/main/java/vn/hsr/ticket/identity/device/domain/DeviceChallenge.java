package vn.hsr.ticket.identity.device.domain;

import java.util.UUID;

/**
 * Challenge đang chờ ký. {@code REGISTER}: gắn với {@code userId} và {@code sessionId}, {@code credentialId} null.
 * {@code LOGIN}: gắn với {@code credentialId}, {@code userId}/{@code sessionId} null.
 */
public record DeviceChallenge(DeviceKeyMessage.Purpose purpose, UUID userId, UUID sessionId, String credentialId,
                              String nonce) {

    @Override
    public String toString() {
        return "DeviceChallenge[purpose=" + purpose + ", userId=" + userId + "]";
    }
}
