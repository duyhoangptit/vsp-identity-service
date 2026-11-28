package vn.hsr.ticket.identity.rbac.infrastructure.persistence;

import java.sql.ResultSet;
import java.sql.SQLException;
import java.sql.Timestamp;
import java.time.Instant;
import java.util.List;
import java.util.Map;
import java.util.Optional;
import java.util.UUID;
import org.springframework.jdbc.core.simple.JdbcClient;
import tools.jackson.core.type.TypeReference;
import tools.jackson.databind.json.JsonMapper;
import vn.hsr.ticket.identity.rbac.domain.AssignmentStatus;
import vn.hsr.ticket.identity.rbac.domain.GrantSource;
import vn.hsr.ticket.identity.rbac.domain.RbacRepository;
import vn.hsr.ticket.identity.rbac.domain.RoleAssignmentRequest;
import vn.hsr.ticket.identity.rbac.domain.UserRole;

public class JdbcRbacRepository implements RbacRepository {

    private static final TypeReference<Map<String, Object>> SCOPE = new TypeReference<>() { };

    private final JdbcClient jdbc;
    private final JsonMapper json;

    public JdbcRbacRepository(JdbcClient jdbc, JsonMapper json) {
        this.jdbc = jdbc;
        this.json = json;
    }

    @Override
    public UserRole save(UserRole r) {
        jdbc.sql("""
                INSERT INTO identity.user_role (user_id, role_id, scope, status, last_recertified_at,
                                                granted_by_user_id, grant_source, granted_at, grant_reason)
                VALUES (:user, :role, CAST(:scope AS jsonb), :status, :recert, :grantedBy, :source,
                        COALESCE(:grantedAt, now()), :reason)
                ON CONFLICT (user_id, role_id) DO UPDATE SET scope = EXCLUDED.scope, status = EXCLUDED.status,
                    last_recertified_at = EXCLUDED.last_recertified_at,
                    granted_by_user_id = EXCLUDED.granted_by_user_id, grant_source = EXCLUDED.grant_source,
                    granted_at = EXCLUDED.granted_at, grant_reason = EXCLUDED.grant_reason
                """)
                .param("user", r.userId()).param("role", r.roleId()).param("scope", json.writeValueAsString(r.scope()))
                .param("status", r.status().name()).param("recert", ts(r.lastRecertifiedAt()))
                .param("grantedBy", r.grantedBy()).param("source", r.source().name())
                .param("grantedAt", ts(r.grantedAt())).param("reason", r.grantReason()).update();
        return r;
    }

    @Override
    public Optional<UserRole> find(UUID userId, int roleId) {
        return jdbc.sql("SELECT * FROM identity.user_role WHERE user_id = :u AND role_id = :r")
                .param("u", userId).param("r", roleId).query((rs, n) -> mapRole(rs)).optional();
    }

    @Override
    public List<UserRole> findActiveByUser(UUID userId) {
        return jdbc.sql("SELECT * FROM identity.user_role WHERE user_id = :u AND status = 'ACTIVE'")
                .param("u", userId).query((rs, n) -> mapRole(rs)).list();
    }

    @Override
    public List<UserRole> findByUserAndStatus(UUID userId, AssignmentStatus status) {
        return jdbc.sql("SELECT * FROM identity.user_role WHERE user_id = :u AND status = :s")
                .param("u", userId).param("s", status.name()).query((rs, n) -> mapRole(rs)).list();
    }

    @Override
    public List<UserRole> findByStatusBefore(AssignmentStatus status, java.time.Instant cutoff) {
        return jdbc.sql("SELECT * FROM identity.user_role WHERE status = :s AND granted_at < :cutoff")
                .param("s", status.name()).param("cutoff", ts(cutoff)).query((rs, n) -> mapRole(rs)).list();
    }

    @Override
    public RoleAssignmentRequest save(RoleAssignmentRequest q) {
        jdbc.sql("""
                INSERT INTO identity.role_assignment_request (id, user_id, role_id, requested_scope,
                    requested_by_user_id, approver_user_id, status, created_at, decided_at, reason)
                VALUES (:id, :user, :role, CAST(:scope AS jsonb), :by, :approver, :status, :createdAt, :decidedAt,
                        :reason)
                ON CONFLICT (id) DO UPDATE SET approver_user_id = EXCLUDED.approver_user_id,
                    status = EXCLUDED.status, decided_at = EXCLUDED.decided_at
                """)
                .param("id", q.id()).param("user", q.userId()).param("role", q.roleId())
                .param("scope", json.writeValueAsString(q.scope())).param("by", q.requestedBy())
                .param("approver", q.approver()).param("status", q.status().name())
                .param("createdAt", ts(q.createdAt())).param("decidedAt", ts(q.decidedAt()))
                .param("reason", q.reason()).update();
        return q;
    }

    @Override
    public Optional<RoleAssignmentRequest> findRequest(UUID requestId) {
        return jdbc.sql("SELECT * FROM identity.role_assignment_request WHERE id = :id").param("id", requestId)
                .query((rs, n) -> mapRequest(rs)).optional();
    }

    @Override
    public List<RoleAssignmentRequest> findPendingRequests(int tenantId) {
        return jdbc.sql("""
                SELECT q.* FROM identity.role_assignment_request q
                JOIN identity.role r ON r.id = q.role_id
                WHERE q.status = 'PENDING' AND r.tenant_id = :t ORDER BY q.created_at
                """).param("t", tenantId).query((rs, n) -> mapRequest(rs)).list();
    }

    @Override
    public int expirePendingRequests(Instant cutoff, Instant now) {
        return jdbc.sql("""
                UPDATE identity.role_assignment_request SET status = 'EXPIRED', decided_at = :now
                WHERE status = 'PENDING' AND created_at < :cutoff
                """).param("now", ts(now)).param("cutoff", ts(cutoff)).update();
    }

    @Override
    public List<UserRole> findRecertificationDue(int tenantId, Instant cutoff, int limit) {
        return jdbc.sql("""
                SELECT ur.* FROM identity.user_role ur
                JOIN identity.role r ON r.id = ur.role_id
                WHERE r.tenant_id = :t AND r.is_sensitive AND ur.status = 'ACTIVE'
                  AND COALESCE(ur.last_recertified_at, ur.granted_at) < :cutoff
                ORDER BY COALESCE(ur.last_recertified_at, ur.granted_at), ur.user_id, ur.role_id
                LIMIT :limit
                """).param("t", tenantId).param("cutoff", ts(cutoff)).param("limit", limit)
                .query((rs, n) -> mapRole(rs)).list();
    }

    @Override
    public List<UserRole> findNotRevokedByUser(UUID userId) {
        return jdbc.sql("SELECT * FROM identity.user_role WHERE user_id = :u AND status <> 'REVOKED'")
                .param("u", userId).query((rs, n) -> mapRole(rs)).list();
    }

    @Override
    public List<RoleAssignmentRequest> findRequests(int tenantId, RoleAssignmentRequest.Status status, UUID userId,
                                                    int limit) {
        String order = status == RoleAssignmentRequest.Status.PENDING ? "q.created_at, q.id" : "q.decided_at DESC, q.id";
        return jdbc.sql("""
                SELECT q.* FROM identity.role_assignment_request q JOIN identity.role r ON r.id = q.role_id
                WHERE r.tenant_id = :t AND q.status = :s AND (CAST(:u AS uuid) IS NULL OR q.user_id = :u)
                ORDER BY""" + " " + order + (limit > 0 ? " LIMIT " + limit : ""))
                .param("t", tenantId).param("s", status.name()).param("u", userId)
                .query((rs, n) -> mapRequest(rs)).list();
    }

    @Override
    public java.util.Set<UUID> findActiveUserIds(java.util.Set<Integer> roleIds) {
        if (roleIds.isEmpty()) {
            return java.util.Set.of();
        }
        return new java.util.HashSet<>(jdbc.sql("""
                SELECT DISTINCT user_id FROM identity.user_role WHERE status = 'ACTIVE' AND role_id = ANY(:ids)""")
                .param("ids", roleIds.toArray(Integer[]::new)).query(UUID.class).list());
    }

    private UserRole mapRole(ResultSet rs) throws SQLException {
        return new UserRole(rs.getObject("user_id", UUID.class), rs.getInt("role_id"),
                scope(rs.getString("scope")), AssignmentStatus.valueOf(rs.getString("status")),
                instant(rs.getTimestamp("last_recertified_at")), rs.getObject("granted_by_user_id", UUID.class),
                GrantSource.valueOf(rs.getString("grant_source")), instant(rs.getTimestamp("granted_at")),
                rs.getString("grant_reason"));
    }

    private RoleAssignmentRequest mapRequest(ResultSet rs) throws SQLException {
        // Trạng thái và người duyệt được khôi phục qua phương thức nghiệp vụ để giữ bất biến của aggregate.
        var q = new RoleAssignmentRequest(rs.getObject("id", UUID.class), rs.getObject("user_id", UUID.class),
                rs.getInt("role_id"), rs.getObject("requested_by_user_id", UUID.class),
                scope(rs.getString("requested_scope")), rs.getTimestamp("created_at").toInstant(),
                rs.getString("reason"));
        UUID approver = rs.getObject("approver_user_id", UUID.class);
        Instant decidedAt = instant(rs.getTimestamp("decided_at"));
        switch (RoleAssignmentRequest.Status.valueOf(rs.getString("status"))) {
            case APPROVED -> q.approve(approver, decidedAt);
            case REJECTED -> q.reject(approver, decidedAt);
            case EXPIRED -> q.expire(decidedAt);
            case PENDING -> { }
        }
        return q;
    }

    private Map<String, Object> scope(String raw) {
        return raw == null ? Map.of() : json.readValue(raw, SCOPE);
    }

    private static Timestamp ts(Instant i) {
        return i == null ? null : Timestamp.from(i);
    }

    private static Instant instant(Timestamp t) {
        return t == null ? null : t.toInstant();
    }
}
