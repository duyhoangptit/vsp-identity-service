package vn.hsr.ticket.identity.device.domain;

import java.time.Duration;
import java.util.Optional;

/** Kho challenge dùng một lần (Redis {@code idn:chal:{sha256 hex(challengeId)}}). */
public interface DeviceChallengeStorePort {

    void put(String challengeId, DeviceChallenge challenge, Duration ttl);

    /** Lấy và xoá nguyên tử: lần gọi sau (hoặc khi đã hết hạn) trả rỗng. */
    Optional<DeviceChallenge> take(String challengeId);
}
