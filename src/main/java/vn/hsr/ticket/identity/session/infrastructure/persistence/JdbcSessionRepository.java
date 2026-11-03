package vn.hsr.ticket.identity.session.infrastructure.persistence;

import java.sql.Array;
import java.sql.Timestamp;
import java.time.Instant;
import java.util.Arrays;
import java.util.List;
import java.util.Optional;
import java.util.UUID;
import org.springframework.jdbc.core.simple.JdbcClient;
import vn.hsr.ticket.identity.session.domain.AuthSession;
import vn.hsr.ticket.identity.session.domain.SessionRepository;

public class JdbcSessionRepository implements SessionRepository {

    private final JdbcClient jdbc;

    public JdbcSessionRepository(JdbcClient jdbc) {
        this.jdbc = jdbc;
    }

    @Override
    public AuthSession save(AuthSession s) {
        jdbc.sql("""
                INSERT INTO identity.auth_session (id, tenant_id, user_id, channel_code, auth_methods, auth_level,
                                                   created_at, expires_at, revoked_at, revoke_reason, last_active_at,
                                                   authenticated_at, scope, user_device_id)
                VALUES (:id, :tenant, :user, :channel, CAST(:methods AS text[]), :level, :createdAt, :expiresAt,
                        :revokedAt, :reason, :lastActive, :authenticatedAt, :scope, :device)
                ON CONFLICT (id) DO UPDATE SET
                    -- Đã thu hồi thì giữ nguyên: bản ghi cũ đọc trước lúc thu hồi không làm phiên sống lại.
                    revoked_at = COALESCE(identity.auth_session.revoked_at, EXCLUDED.revoked_at),
                    revoke_reason = COALESCE(identity.auth_session.revoke_reason, EXCLUDED.revoke_reason),
                    last_active_at = GREATEST(identity.auth_session.last_active_at, EXCLUDED.last_active_at),
                    authenticated_at = GREATEST(identity.auth_session.authenticated_at, EXCLUDED.authenticated_at)
                """)
                .param("id", s.id()).param("tenant", s.tenantId()).param("user", s.userId())
                .param("channel", s.channel()).param("methods", toArrayLiteral(s.authMethods()))
                .param("level", (short) s.authLevel()).param("createdAt", Timestamp.from(s.createdAt()))
                .param("expiresAt", Timestamp.from(s.expiresAt()))
                .param("revokedAt", s.revokedAt() == null ? null : Timestamp.from(s.revokedAt()))
                .param("reason", s.revokeReason()).param("lastActive", Timestamp.from(s.lastActiveAt()))
                .param("authenticatedAt", Timestamp.from(s.authenticatedAt())).param("scope", s.scope())
                .param("device", s.userDeviceId()).update();
        return s;
    }

    @Override
    public void touch(UUID sessionId, Instant at) {
        jdbc.sql("""
                UPDATE identity.auth_session SET last_active_at = GREATEST(last_active_at, :at)
                WHERE id = :id AND revoked_at IS NULL
                """).param("id", sessionId).param("at", Timestamp.from(at)).update();
    }

    @Override
    public boolean reauthenticate(UUID sessionId, Instant at) {
        return jdbc.sql("""
                UPDATE identity.auth_session
                SET authenticated_at = GREATEST(COALESCE(authenticated_at, created_at), :at),
                    last_active_at = GREATEST(last_active_at, :at)
                WHERE id = :id AND revoked_at IS NULL AND expires_at > :at
                """).param("id", sessionId).param("at", Timestamp.from(at)).update() > 0;
    }

    @Override
    public int deleteExpiredBefore(Instant cutoff, int limit) {
        // Theo lô để không giữ khoá và WAL lớn; dùng chỉ mục ix_auth_session_expires_at.
        return jdbc.sql("""
                DELETE FROM identity.auth_session WHERE id IN (
                    SELECT id FROM identity.auth_session WHERE expires_at < :cutoff
                    LIMIT :limit FOR UPDATE SKIP LOCKED)
                """).param("cutoff", Timestamp.from(cutoff)).param("limit", limit).update();
    }

    @Override
    public int anonymizeCreatedBefore(Instant cutoff, int limit) {
        return jdbc.sql("""
                UPDATE identity.auth_session SET ip_address = NULL, user_agent = NULL WHERE id IN (
                    SELECT id FROM identity.auth_session
                    WHERE created_at < :cutoff AND (ip_address IS NOT NULL OR user_agent IS NOT NULL)
                    LIMIT :limit FOR UPDATE SKIP LOCKED)
                """).param("cutoff", Timestamp.from(cutoff)).param("limit", limit).update();
    }

    @Override
    public Optional<AuthSession> findById(UUID id) {
        return jdbc.sql("SELECT * FROM identity.auth_session WHERE id = :id").param("id", id)
                .query((rs, n) -> map(rs)).optional();
    }

    @Override
    public List<AuthSession> findActiveByUser(UUID userId) {
        return jdbc.sql("SELECT * FROM identity.auth_session WHERE user_id = :user AND revoked_at IS NULL "
                + "AND expires_at > now()").param("user", userId).query((rs, n) -> map(rs)).list();
    }

    @Override
    public List<AuthSession> findActiveByDevice(UUID userId, UUID userDeviceId, Instant now) {
        return jdbc.sql("SELECT * FROM identity.auth_session WHERE user_id = :user AND user_device_id = :device "
                + "AND revoked_at IS NULL AND expires_at > :now").param("user", userId).param("device", userDeviceId)
                .param("now", Timestamp.from(now)).query((rs, n) -> map(rs)).list();
    }

    @Override
    public void detachDevices(UUID userId) {
        jdbc.sql("UPDATE identity.auth_session SET user_device_id = NULL "
                + "WHERE user_id = :user AND user_device_id IS NOT NULL").param("user", userId).update();
    }

    private static AuthSession map(java.sql.ResultSet rs) throws java.sql.SQLException {
        Array methods = rs.getArray("auth_methods");
        List<String> amr = Arrays.asList((String[]) methods.getArray());
        return new AuthSession(rs.getObject("id", UUID.class), rs.getInt("tenant_id"),
                rs.getObject("user_id", UUID.class), rs.getString("channel_code"), null, amr,
                rs.getInt("auth_level"), rs.getTimestamp("created_at").toInstant(),
                rs.getTimestamp("expires_at").toInstant(), instant(rs.getTimestamp("revoked_at")),
                rs.getString("revoke_reason"), instant(rs.getTimestamp("last_active_at")),
                instant(rs.getTimestamp("authenticated_at")), rs.getString("scope"),
                rs.getObject("user_device_id", UUID.class));
    }

    private static Instant instant(Timestamp t) {
        return t == null ? null : t.toInstant();
    }

    private static String toArrayLiteral(List<String> values) {
        return "{" + String.join(",", values.stream().map(v -> "\"" + v.replace("\"", "") + "\"").toList()) + "}";
    }
}
