package vn.hsr.ticket.identity.session.api;

import java.time.Instant;
import java.util.List;
import java.util.UUID;

/**
 * {@code authenticatedAt}: lần xác thực mạnh gần nhất (đăng nhập hoặc step-up), là claim {@code auth_time}.
 * {@code scope}: phạm vi hạn chế của phiên, là claim {@code scope}; null là phiên đầy đủ.
 * {@code userDeviceId}: thiết bị gắn khoá đã mở phiên; null nếu không có.
 */
public record SessionView(UUID id, UUID userId, int tenantId, String channel, String deviceRef,
                          List<String> authMethods, int authLevel, Instant createdAt, Instant expiresAt,
                          Instant authenticatedAt, String scope, UUID userDeviceId) {

    public SessionView(UUID id, UUID userId, int tenantId, String channel, String deviceRef, List<String> authMethods,
                       int authLevel, Instant createdAt, Instant expiresAt, Instant authenticatedAt, String scope) {
        this(id, userId, tenantId, channel, deviceRef, authMethods, authLevel, createdAt, expiresAt, authenticatedAt,
                scope, null);
    }

    public SessionView(UUID id, UUID userId, int tenantId, String channel, String deviceRef, List<String> authMethods,
                       int authLevel, Instant createdAt, Instant expiresAt, Instant authenticatedAt) {
        this(id, userId, tenantId, channel, deviceRef, authMethods, authLevel, createdAt, expiresAt, authenticatedAt,
                null, null);
    }

    public SessionView(UUID id, UUID userId, int tenantId, String channel, String deviceRef, List<String> authMethods,
                       int authLevel, Instant createdAt, Instant expiresAt) {
        this(id, userId, tenantId, channel, deviceRef, authMethods, authLevel, createdAt, expiresAt, createdAt, null, null);
    }
}
