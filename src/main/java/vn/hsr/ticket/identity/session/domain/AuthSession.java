package vn.hsr.ticket.identity.session.domain;

import java.time.Instant;
import java.util.List;
import java.util.Objects;
import java.util.UUID;

/** Phiên đăng nhập (sid). Thu hồi phiên vô hiệu hoá mọi access token mang sid này qua denylist. */
public final class AuthSession {

    private final UUID id;
    private final int tenantId;
    private final UUID userId;
    private final String channel;
    private final String deviceRef;
    private final List<String> authMethods;
    private final int authLevel;
    private final Instant createdAt;
    private final Instant expiresAt;
    private Instant revokedAt;
    private String revokeReason;

    public AuthSession(UUID id, int tenantId, UUID userId, String channel, String deviceRef,
                       List<String> authMethods, int authLevel, Instant createdAt, Instant expiresAt,
                       Instant revokedAt, String revokeReason) {
        this.id = Objects.requireNonNull(id);
        this.tenantId = tenantId;
        this.userId = Objects.requireNonNull(userId);
        this.channel = channel;
        this.deviceRef = deviceRef;
        this.authMethods = List.copyOf(authMethods);
        this.authLevel = authLevel;
        this.createdAt = Objects.requireNonNull(createdAt);
        this.expiresAt = Objects.requireNonNull(expiresAt);
        this.revokedAt = revokedAt;
        this.revokeReason = revokeReason;
    }

    public boolean isActive(Instant now) {
        return revokedAt == null && now.isBefore(expiresAt);
    }

    public void revoke(Instant now, String reason) {
        if (revokedAt == null) {
            revokedAt = now;
            revokeReason = reason;
        }
    }

    public UUID id() {
        return id;
    }

    public int tenantId() {
        return tenantId;
    }

    public UUID userId() {
        return userId;
    }

    public String channel() {
        return channel;
    }

    public String deviceRef() {
        return deviceRef;
    }

    public List<String> authMethods() {
        return authMethods;
    }

    public int authLevel() {
        return authLevel;
    }

    public Instant createdAt() {
        return createdAt;
    }

    public Instant expiresAt() {
        return expiresAt;
    }

    public Instant revokedAt() {
        return revokedAt;
    }

    public String revokeReason() {
        return revokeReason;
    }
}
