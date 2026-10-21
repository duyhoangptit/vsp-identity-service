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
                                                   created_at, expires_at, revoked_at, revoke_reason)
                VALUES (:id, :tenant, :user, :channel, CAST(:methods AS text[]), :level, :createdAt, :expiresAt,
                        :revokedAt, :reason)
                ON CONFLICT (id) DO UPDATE SET revoked_at = EXCLUDED.revoked_at, revoke_reason = EXCLUDED.revoke_reason
                """)
                .param("id", s.id()).param("tenant", s.tenantId()).param("user", s.userId())
                .param("channel", s.channel()).param("methods", toArrayLiteral(s.authMethods()))
                .param("level", (short) s.authLevel()).param("createdAt", Timestamp.from(s.createdAt()))
                .param("expiresAt", Timestamp.from(s.expiresAt()))
                .param("revokedAt", s.revokedAt() == null ? null : Timestamp.from(s.revokedAt()))
                .param("reason", s.revokeReason()).update();
        return s;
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

    private static AuthSession map(java.sql.ResultSet rs) throws java.sql.SQLException {
        Array methods = rs.getArray("auth_methods");
        List<String> amr = Arrays.asList((String[]) methods.getArray());
        return new AuthSession(rs.getObject("id", UUID.class), rs.getInt("tenant_id"),
                rs.getObject("user_id", UUID.class), rs.getString("channel_code"), null, amr,
                rs.getInt("auth_level"), rs.getTimestamp("created_at").toInstant(),
                rs.getTimestamp("expires_at").toInstant(), instant(rs.getTimestamp("revoked_at")),
                rs.getString("revoke_reason"));
    }

    private static Instant instant(Timestamp t) {
        return t == null ? null : t.toInstant();
    }

    private static String toArrayLiteral(List<String> values) {
        return "{" + String.join(",", values.stream().map(v -> "\"" + v.replace("\"", "") + "\"").toList()) + "}";
    }
}
