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
    private Instant lastActiveAt;
    private Instant authenticatedAt;
    private final String scope;
    private final UUID userDeviceId;

    public AuthSession(UUID id, int tenantId, UUID userId, String channel, String deviceRef,
                       List<String> authMethods, int authLevel, Instant createdAt, Instant expiresAt,
                       Instant revokedAt, String revokeReason, Instant lastActiveAt) {
        this(id, tenantId, userId, channel, deviceRef, authMethods, authLevel, createdAt, expiresAt, revokedAt,
                revokeReason, lastActiveAt, null);
    }

    /**
     * @param lastActiveAt    lần refresh gần nhất; null thì coi như lúc tạo phiên
     * @param authenticatedAt lần xác thực mạnh gần nhất (đăng nhập, step-up); null thì coi như lúc tạo phiên
     */
    public AuthSession(UUID id, int tenantId, UUID userId, String channel, String deviceRef,
                       List<String> authMethods, int authLevel, Instant createdAt, Instant expiresAt,
                       Instant revokedAt, String revokeReason, Instant lastActiveAt, Instant authenticatedAt) {
        this(id, tenantId, userId, channel, deviceRef, authMethods, authLevel, createdAt, expiresAt, revokedAt,
                revokeReason, lastActiveAt, authenticatedAt, null);
    }

    public AuthSession(UUID id, int tenantId, UUID userId, String channel, String deviceRef,
                       List<String> authMethods, int authLevel, Instant createdAt, Instant expiresAt,
                       Instant revokedAt, String revokeReason, Instant lastActiveAt, Instant authenticatedAt,
                       String scope) {
        this(id, tenantId, userId, channel, deviceRef, authMethods, authLevel, createdAt, expiresAt, revokedAt,
                revokeReason, lastActiveAt, authenticatedAt, scope, null);
    }

    /**
     * @param scope       phạm vi hạn chế (vd {@code booking:self} cho webview đối tác); null là phiên đầy đủ
     * @param userDeviceId thiết bị gắn khoá đã mở phiên; null nếu không có
     */
    public AuthSession(UUID id, int tenantId, UUID userId, String channel, String deviceRef,
                       List<String> authMethods, int authLevel, Instant createdAt, Instant expiresAt,
                       Instant revokedAt, String revokeReason, Instant lastActiveAt, Instant authenticatedAt,
                       String scope, UUID userDeviceId) {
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
        this.lastActiveAt = lastActiveAt == null ? createdAt : lastActiveAt;
        this.authenticatedAt = authenticatedAt == null ? createdAt : authenticatedAt;
        this.scope = scope;
        this.userDeviceId = userDeviceId;
    }

    public UUID userDeviceId() {
        return userDeviceId;
    }

    public String scope() {
        return scope;
    }

    public boolean isActive(Instant now) {
        return revokedAt == null && now.isBefore(expiresAt);
    }

    /** Phiên không được dùng (refresh) quá {@code idleTimeout}. */
    public boolean isIdle(Instant now, java.time.Duration idleTimeout) {
        return idleTimeout != null && !now.isBefore(lastActiveAt.plus(idleTimeout));
    }

    public void touch(Instant now) {
        if (now.isAfter(lastActiveAt)) {
            lastActiveAt = now;
        }
    }

    public Instant lastActiveAt() {
        return lastActiveAt;
    }

    /** Nguồn của claim {@code auth_time}. */
    public Instant authenticatedAt() {
        return authenticatedAt;
    }

    /** Xác thực lại (step-up): chỉ tiến lên, cũng tính là một lần dùng phiên. */
    public void reauthenticate(Instant now) {
        if (now.isAfter(authenticatedAt)) {
            authenticatedAt = now;
        }
        touch(now);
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
