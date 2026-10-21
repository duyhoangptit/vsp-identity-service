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
                INSERT INTO identity.user_role (user_id, role_id, scope, status, last_recertified_at)
                VALUES (:user, :role, CAST(:scope AS jsonb), :status, :recert)
                ON CONFLICT (user_id, role_id) DO UPDATE SET scope = EXCLUDED.scope, status = EXCLUDED.status,
                    last_recertified_at = EXCLUDED.last_recertified_at
                """)
                .param("user", r.userId()).param("role", r.roleId()).param("scope", json.writeValueAsString(r.scope()))
                .param("status", r.status().name()).param("recert", ts(r.lastRecertifiedAt())).update();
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
    public RoleAssignmentRequest save(RoleAssignmentRequest q) {
        jdbc.sql("""
                INSERT INTO identity.role_assignment_request (id, user_id, role_id, requested_scope,
                    requested_by_user_id, approver_user_id, status, created_at, decided_at)
                VALUES (:id, :user, :role, CAST(:scope AS jsonb), :by, :approver, :status, :createdAt, :decidedAt)
                ON CONFLICT (id) DO UPDATE SET approver_user_id = EXCLUDED.approver_user_id,
                    status = EXCLUDED.status, decided_at = EXCLUDED.decided_at
                """)
                .param("id", q.id()).param("user", q.userId()).param("role", q.roleId())
                .param("scope", json.writeValueAsString(q.scope())).param("by", q.requestedBy())
                .param("approver", q.approver()).param("status", q.status().name())
                .param("createdAt", ts(q.createdAt())).param("decidedAt", ts(q.decidedAt())).update();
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

    private UserRole mapRole(ResultSet rs) throws SQLException {
        return new UserRole(rs.getObject("user_id", UUID.class), rs.getInt("role_id"),
                scope(rs.getString("scope")), AssignmentStatus.valueOf(rs.getString("status")),
                instant(rs.getTimestamp("last_recertified_at")));
    }

    private RoleAssignmentRequest mapRequest(ResultSet rs) throws SQLException {
        // Trạng thái và người duyệt được khôi phục qua phương thức nghiệp vụ để giữ bất biến của aggregate.
        var q = new RoleAssignmentRequest(rs.getObject("id", UUID.class), rs.getObject("user_id", UUID.class),
                rs.getInt("role_id"), rs.getObject("requested_by_user_id", UUID.class),
                scope(rs.getString("requested_scope")), rs.getTimestamp("created_at").toInstant());
        UUID approver = rs.getObject("approver_user_id", UUID.class);
        Instant decidedAt = instant(rs.getTimestamp("decided_at"));
        switch (RoleAssignmentRequest.Status.valueOf(rs.getString("status"))) {
            case APPROVED -> q.approve(approver, decidedAt);
            case REJECTED -> q.reject(approver, decidedAt);
            default -> { }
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
