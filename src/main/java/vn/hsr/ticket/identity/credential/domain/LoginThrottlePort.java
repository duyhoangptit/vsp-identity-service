package vn.hsr.ticket.identity.credential.domain;

import java.time.Duration;
import java.util.Optional;
import java.util.UUID;

/** Đếm lần sai mật khẩu và khoá tạm theo người dùng (idn:lock:{uid}). Redis lỗi thì ném lỗi, không bỏ qua. */
public interface LoginThrottlePort {

    Optional<Duration> lockRemaining(UUID userId);

    /** @return số lần sai trong cửa sổ {@code window}, tính cả lần này. */
    int recordFailure(UUID userId, Duration window);

    void lock(UUID userId, Duration duration);

    void reset(UUID userId);

    /** Gỡ khoá tạm và xoá bộ đếm. */
    void unlock(UUID userId);
}
