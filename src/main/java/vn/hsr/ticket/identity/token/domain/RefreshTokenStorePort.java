package vn.hsr.ticket.identity.token.domain;

import java.time.Duration;

/** Lưu refresh token (băm SHA-256) trong Redis. {@code rotate} phải nguyên tử (Lua) để phát hiện tái sử dụng. */
public interface RefreshTokenStorePort {

    void create(String tokenHash, RefreshData data, Duration ttl);

    RefreshRotation rotate(String presentedHash, String newHash, Duration ttl, Duration grace);

    /** Dữ liệu của refresh token đang hiệu lực, rỗng nếu đã xoay, hết hạn hoặc không tồn tại. */
    java.util.Optional<RefreshData> find(String tokenHash);

    void delete(String tokenHash);
}
