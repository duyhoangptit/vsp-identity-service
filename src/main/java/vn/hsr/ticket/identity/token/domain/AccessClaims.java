package vn.hsr.ticket.identity.token.domain;

import java.time.Instant;
import vn.hsr.ticket.identity.token.api.VerificationKeysApi;
import java.util.List;
import java.util.UUID;

/**
 * Claims của access token (ES256, CLAUDE.md mục 5.1). Không chứa PII. Tenant nằm trong {@code issuer}.
 * {@code acr} là chuỗi "1"|"2"|"3"; {@code acr}/{@code authTime} phục vụ step-up giai đoạn ví.
 * {@code staff} chỉ có giá trị với realm nhân viên; khách hàng không nhúng permission (token nhỏ, mục 5.1).
 * {@code scope} chỉ có với phiên hạn chế (webview đối tác: {@code booking:self}); gateway coi token có {@code scope}
 * là chỉ được làm các việc trong scope đó.
 */
public record AccessClaims(String issuer, UUID subject, UUID sessionId, String channel,
                           String acr, List<String> amr, Instant authTime, Instant issuedAt, Instant expiresAt,
                           String jwtId, StaffClaims staff, String scope) {

    public static final String AUDIENCE = VerificationKeysApi.AUDIENCE;

    public AccessClaims(String issuer, UUID subject, UUID sessionId, String channel, String acr, List<String> amr,
                        Instant authTime, Instant issuedAt, Instant expiresAt, String jwtId, StaffClaims staff) {
        this(issuer, subject, sessionId, channel, acr, amr, authTime, issuedAt, expiresAt, jwtId, staff, null);
    }

    public AccessClaims(String issuer, UUID subject, UUID sessionId, String channel, String acr, List<String> amr,
                        Instant authTime, Instant issuedAt, Instant expiresAt, String jwtId) {
        this(issuer, subject, sessionId, channel, acr, amr, authTime, issuedAt, expiresAt, jwtId, null, null);
    }
}
