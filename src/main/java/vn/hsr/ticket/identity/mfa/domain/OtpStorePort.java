package vn.hsr.ticket.identity.mfa.domain;

import vn.hsr.ticket.identity.mfa.api.OtpPurpose;

import java.time.Duration;
import java.util.Optional;

/** Lưu OTP và bộ đếm. Cài đặt Redis, mọi khoá có TTL. {@code key} là khoá ổn định từ AccountApi.identifierKey. */
public interface OtpStorePort {

    void put(String key, OtpPurpose purpose, OtpRecord record, Duration ttl);

    Optional<OtpRecord> get(String key, OtpPurpose purpose);

    void delete(String key, OtpPurpose purpose);

    /**
     * Xoá bản ghi OTP nếu băm khớp và định danh không đang bị khoá, nguyên tử.
     * Chỉ một trong nhiều request song song cùng mã đúng nhận được {@code true}.
     */
    boolean consumeIfMatches(String key, OtpPurpose purpose, byte[] codeHash);

    /** @return số lần sai sau khi tăng. Bộ đếm hết hạn sau {@code ttl} kể từ lần sai đầu. */
    int incrementFailures(String key, OtpPurpose purpose, Duration ttl);

    void resetFailures(String key, OtpPurpose purpose);

    void lock(String key, OtpPurpose purpose, Duration duration);

    /** @return thời gian khoá còn lại, rỗng nếu không khoá. */
    Optional<Duration> lockRemaining(String key, OtpPurpose purpose);
}
