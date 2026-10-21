package vn.hsr.ticket.identity.auth.api;

import java.time.Instant;
import java.util.UUID;

/** {@code userId} null khi SĐT không có tài khoản. Không mang SĐT, IP hay mật khẩu. */
public record LoginFailedPayload(UUID userId, String tenant, String channel, String method, String reason,
                                 String requestId, Instant at) {
}
