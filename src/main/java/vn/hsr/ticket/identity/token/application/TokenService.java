package vn.hsr.ticket.identity.token.application;

import java.nio.charset.StandardCharsets;
import java.security.MessageDigest;
import java.security.NoSuchAlgorithmException;
import java.security.SecureRandom;
import java.time.Clock;
import java.time.Duration;
import java.time.Instant;
import java.util.Base64;
import java.util.HexFormat;
import java.util.List;
import java.util.UUID;
import vn.hsr.ticket.identity.policy.api.TenantApi;
import vn.hsr.ticket.identity.policy.api.TenantView;
import vn.hsr.ticket.identity.session.api.SessionApi;
import vn.hsr.ticket.identity.session.api.SessionView;
import vn.hsr.ticket.identity.shared.kernel.DomainException;
import vn.hsr.ticket.identity.shared.kernel.IdentityError;
import vn.hsr.ticket.identity.shared.kernel.Topics;
import vn.hsr.ticket.identity.shared.kernel.Ulid;
import vn.hsr.ticket.identity.shared.port.OutboxPort;
import vn.hsr.ticket.identity.shared.port.UnitOfWorkPort;
import vn.hsr.ticket.identity.token.api.TokenApi;
import vn.hsr.ticket.identity.token.api.TokenPair;
import vn.hsr.ticket.identity.token.api.TokenReuseDetectedPayload;
import vn.hsr.ticket.identity.token.domain.AccessClaims;
import vn.hsr.ticket.identity.token.domain.AccessTokenIssuerPort;
import vn.hsr.ticket.identity.token.domain.RefreshData;
import vn.hsr.ticket.identity.token.domain.RefreshRotation;
import vn.hsr.ticket.identity.token.domain.RefreshTokenStorePort;
import vn.hsr.ticket.identity.token.domain.StaffClaims;
import vn.hsr.ticket.identity.token.domain.StaffClaimsPort;

/** Cấp và xoay token: access JWT 15 phút, refresh opaque xoay vòng 30 ngày, phát hiện tái sử dụng. */
public class TokenService implements TokenApi {

    public static final Duration ACCESS_TTL = Duration.ofMinutes(15);
    public static final Duration REFRESH_TTL = Duration.ofDays(30);
    public static final Duration GRACE = Duration.ofSeconds(10);

    static final String STAFF_REALM = "STAFF";

    private final AccessTokenIssuerPort issuer;
    private final StaffClaimsPort staffClaims;
    private final RefreshTokenStorePort refreshStore;
    private final SessionApi sessions;
    private final TenantApi tenants;
    private final OutboxPort outbox;
    private final UnitOfWorkPort unitOfWork;
    private final Clock clock;
    private final SecureRandom random = new SecureRandom();

    public TokenService(AccessTokenIssuerPort issuer, StaffClaimsPort staffClaims, RefreshTokenStorePort refreshStore,
                        SessionApi sessions, TenantApi tenants, OutboxPort outbox, UnitOfWorkPort unitOfWork,
                        Clock clock) {
        this.issuer = issuer;
        this.staffClaims = staffClaims;
        this.refreshStore = refreshStore;
        this.sessions = sessions;
        this.tenants = tenants;
        this.outbox = outbox;
        this.unitOfWork = unitOfWork;
        this.clock = clock;
    }

    @Override
    public TokenPair issue(SessionView session, String acr) {
        // Tenant lấy từ phiên: khoá ký và iss luôn cùng một realm với phiên, không do caller truyền vào.
        TenantView tenant = tenants.requireById(session.tenantId());
        String refresh = newRefreshToken();
        refreshStore.create(sha256(refresh), new RefreshData(session.id(), session.userId(), session.tenantId(),
                session.channel(), acr), refreshTtl(session));
        return TokenPair.bearer(accessToken(session.id(), session.userId(), tenant,
                session.channel(), acr, session.authMethods(), session.authenticatedAt(), session.scope()), refresh,
                ACCESS_TTL.toSeconds());
    }

    @Override
    public TokenPair refresh(String refreshToken) {
        if (refreshToken == null || refreshToken.isBlank()) {
            throw new DomainException(IdentityError.REFRESH_TOKEN_INVALID);
        }
        String newToken = newRefreshToken();
        RefreshRotation rotation = refreshStore.rotate(sha256(refreshToken), sha256(newToken), REFRESH_TTL, GRACE);
        switch (rotation.outcome()) {
            case UNKNOWN -> throw new DomainException(IdentityError.REFRESH_TOKEN_INVALID);
            case REUSED -> {
                handleReuse(rotation.data().orElseThrow());
                throw new DomainException(IdentityError.REFRESH_TOKEN_INVALID);
            }
            default -> { }
        }
        RefreshData data = rotation.data().orElseThrow();
        SessionView session = sessions.resume(data.sessionId()).orElseThrow(() -> {
            refreshStore.delete(sha256(newToken));
            return new DomainException(IdentityError.SESSION_REVOKED);
        });
        // Issuer lấy từ tenant hiện hành, không từ dữ liệu lưu cùng refresh token cách đây tới 30 ngày.
        TenantView tenant = tenants.requireById(data.tenantId());
        return TokenPair.bearer(accessToken(session.id(), session.userId(), tenant,
                data.channel(), data.acr(), session.authMethods(), session.authenticatedAt(), session.scope()), newToken,
                ACCESS_TTL.toSeconds());
    }

    @Override
    public void revokeRefreshToken(String refreshToken, UUID expectedSessionId) {
        if (refreshToken == null || refreshToken.isBlank()) {
            return;
        }
        String hash = sha256(refreshToken);
        refreshStore.find(hash).ifPresent(data -> {
            if (!data.sessionId().equals(expectedSessionId)) {
                throw new DomainException(IdentityError.REFRESH_TOKEN_INVALID);
            }
            refreshStore.delete(hash);
        });
    }

    private void handleReuse(RefreshData data) {
        sessions.revoke(data.sessionId(), "REUSE_DETECTED");
        unitOfWork.run(() -> outbox.append(OutboxPort.OutboxMessage.of("AuthSession", data.sessionId().toString(),
                Topics.TOKEN_REUSE_DETECTED, "TokenReuseDetected",
                new TokenReuseDetectedPayload(data.sessionId(), data.userId(), data.channel(), clock.instant()))));
    }

    private Duration refreshTtl(SessionView session) {
        Duration untilSessionEnd = Duration.between(clock.instant(), session.expiresAt());
        return untilSessionEnd.compareTo(REFRESH_TTL) < 0 ? untilSessionEnd : REFRESH_TTL;
    }

    /**
     * Token nhân viên mang vai trò/quyền đọc lại từ rbac mỗi lần cấp và refresh: thu hồi hay gán vai trò có hiệu lực
     * trong tối đa {@link #ACCESS_TTL}.
     */
    private String accessToken(UUID sid, UUID userId, TenantView tenant, String channel, String acr,
                               List<String> amr, Instant authTime, String scope) {
        Instant now = issuedAt(userId);
        StaffClaims staff = STAFF_REALM.equals(tenant.realmType()) ? staffClaims.claimsFor(userId) : null;
        return issuer.issue(tenant.code(), new AccessClaims(tenant.issuer(), userId, sid, channel, acr, amr, authTime,
                now, now.plus(ACCESS_TTL), Ulid.toString(Ulid.next(clock)), staff, scope));
    }

    /**
     * Thời điểm cấp token. Nếu người dùng vừa bị thu hồi trong cùng giây, đẩy {@code iat} lên giây kế tiếp để token
     * mới không bị mốc {@code iat <= mốc} (CLAUDE.md mục 5.3) loại nhầm; lệch dưới 1 giây.
     */
    private Instant issuedAt(UUID userId) {
        Instant now = clock.instant();
        return sessions.userRevokedSince(userId)
                .filter(mark -> now.getEpochSecond() <= mark.getEpochSecond())
                .map(mark -> Instant.ofEpochSecond(mark.getEpochSecond() + 1))
                .orElse(now);
    }

    private String newRefreshToken() {
        byte[] bytes = new byte[32];
        random.nextBytes(bytes);
        return Base64.getUrlEncoder().withoutPadding().encodeToString(bytes);
    }

    static String sha256(String value) {
        try {
            return HexFormat.of().formatHex(
                    MessageDigest.getInstance("SHA-256").digest(value.getBytes(StandardCharsets.UTF_8)));
        } catch (NoSuchAlgorithmException e) {
            throw new IllegalStateException(e);
        }
    }
}
