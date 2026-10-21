package vn.hsr.ticket.identity.auth.domain;

import java.util.UUID;

/** Đăng nhập mật khẩu đã đúng, đang chờ yếu tố thứ hai. Không chứa SĐT. */
public record PendingMfa(UUID userId, String tenantCode, String channel, String deviceRef, String requestId,
                         String identifierKey) {
}
