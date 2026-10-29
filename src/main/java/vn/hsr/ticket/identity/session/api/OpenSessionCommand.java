package vn.hsr.ticket.identity.session.api;

import java.time.Duration;
import java.util.List;
import java.util.UUID;

/** {@code lifetime}: khách 30 ngày (trượt theo refresh), nhân viên 8 giờ hoặc chốt ca (BR-101). */
/**
 * {@code scope}: phạm vi hạn chế của phiên (vd {@code booking:self}); null là phiên đầy đủ của realm.
 * {@code userDeviceId}: thiết bị đã gắn khoá mở phiên này ({@code identity.user_device}); null nếu không có.
 */
public record OpenSessionCommand(UUID userId, int tenantId, String channel, String deviceRef,
                                 List<String> authMethods, int authLevel, Duration lifetime, String scope,
                                 UUID userDeviceId) {

    public OpenSessionCommand(UUID userId, int tenantId, String channel, String deviceRef, List<String> authMethods,
                              int authLevel, Duration lifetime) {
        this(userId, tenantId, channel, deviceRef, authMethods, authLevel, lifetime, null, null);
    }

    public OpenSessionCommand(UUID userId, int tenantId, String channel, String deviceRef, List<String> authMethods,
                              int authLevel, Duration lifetime, String scope) {
        this(userId, tenantId, channel, deviceRef, authMethods, authLevel, lifetime, scope, null);
    }
}
