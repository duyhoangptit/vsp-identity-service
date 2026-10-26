package vn.hsr.ticket.identity.session.api;

import java.time.Duration;
import java.util.List;
import java.util.UUID;

/** {@code lifetime}: khách 30 ngày (trượt theo refresh), nhân viên 8 giờ hoặc chốt ca (BR-101). */
/** {@code scope}: phạm vi hạn chế của phiên (vd {@code booking:self}); null là phiên đầy đủ của realm. */
public record OpenSessionCommand(UUID userId, int tenantId, String channel, String deviceRef,
                                 List<String> authMethods, int authLevel, Duration lifetime, String scope) {

    public OpenSessionCommand(UUID userId, int tenantId, String channel, String deviceRef, List<String> authMethods,
                              int authLevel, Duration lifetime) {
        this(userId, tenantId, channel, deviceRef, authMethods, authLevel, lifetime, null);
    }
}
