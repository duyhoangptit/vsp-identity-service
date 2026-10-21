package vn.hsr.ticket.identity.shared.port;

import java.time.Duration;

/** Giới hạn tốc độ theo cửa sổ cố định, nguyên tử. Triển khai bằng Redis. */
public interface RateLimiterPort {

    /** @return true nếu còn trong hạn mức và đã ghi nhận một lượt. */
    boolean tryAcquire(String key, int limit, Duration window);
}
