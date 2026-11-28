package vn.hsr.ticket.identity.rbac.infrastructure.persistence;

import java.sql.Array;
import java.sql.ResultSet;
import java.sql.SQLException;
import java.util.Arrays;
import java.util.HashSet;
import java.util.Optional;
import org.springframework.jdbc.core.simple.JdbcClient;
import vn.hsr.ticket.identity.rbac.domain.Role;
import vn.hsr.ticket.identity.rbac.domain.RoleRepository;

public class JdbcRoleRepository implements RoleRepository {

    private static final String SELECT_ROLE = """
            SELECT r.*, a.app_code FROM identity.role r JOIN identity.application a ON a.id = r.application_id""";

    private final JdbcClient jdbc;

    public JdbcRoleRepository(JdbcClient jdbc) {
        this.jdbc = jdbc;
    }

    @Override
    public Optional<Role> findByCode(int tenantId, String roleCode) {
        return jdbc.sql(SELECT_ROLE + " WHERE r.tenant_id = :t AND r.role_code = :c")
                .param("t", tenantId).param("c", roleCode).query((rs, n) -> map(rs)).optional();
    }

    @Override
    public Optional<Role> findById(int roleId) {
        return jdbc.sql(SELECT_ROLE + " WHERE r.id = :id").param("id", roleId)
                .query((rs, n) -> map(rs)).optional();
    }

    @Override
    public java.util.List<Role> findAllByTenant(int tenantId) {
        return jdbc.sql(SELECT_ROLE + " WHERE r.tenant_id = :t ORDER BY r.role_code").param("t", tenantId)
                .query((rs, n) -> map(rs)).list();
    }

    private Role map(ResultSet rs) throws SQLException {
        int id = rs.getInt("id");
        Array keys = rs.getArray("required_scope_keys");
        var permissions = new HashSet<>(jdbc.sql("""
                SELECT p.permission_code FROM identity.role_permission rp
                JOIN identity.permission p ON p.id = rp.permission_id WHERE rp.role_id = :id
                """).param("id", id).query(String.class).list());
        var updated = rs.getTimestamp("updated_at");
        return new Role(id, rs.getInt("tenant_id"), rs.getString("role_code"), rs.getBoolean("is_sensitive"),
                Arrays.asList((String[]) keys.getArray()), permissions, rs.getString("app_code"),
                rs.getString("name_vi"), rs.getString("status"), rs.getLong("version"),
                updated == null ? null : updated.toInstant());
    }
}
