package vn.hsr.ticket.identity.rbac.infrastructure.persistence;

import java.sql.ResultSet;
import java.sql.SQLException;
import java.util.List;
import java.util.Optional;
import org.springframework.jdbc.core.simple.JdbcClient;
import vn.hsr.ticket.identity.rbac.domain.Permission;
import vn.hsr.ticket.identity.rbac.domain.PermissionRepository;

public class JdbcPermissionRepository implements PermissionRepository {

    private static final String SELECT = """
            SELECT p.id, p.permission_code, p.description_vi, p.updated_at, a.app_code
            FROM identity.permission p JOIN identity.application a ON a.id = p.application_id""";

    protected final JdbcClient jdbc;

    public JdbcPermissionRepository(JdbcClient jdbc) {
        this.jdbc = jdbc;
    }

    @Override
    public List<Permission> findAll() {
        return jdbc.sql(SELECT + " ORDER BY p.permission_code").query((rs, n) -> map(rs)).list();
    }

    @Override
    public Optional<Permission> findByCode(String code) {
        return jdbc.sql(SELECT + " WHERE p.permission_code = :c").param("c", code).query((rs, n) -> map(rs)).optional();
    }

    @Override
    public Permission insert(String code, int applicationId, String descriptionVi) {
        jdbc.sql("""
                INSERT INTO identity.permission (permission_code, description_vi, application_id)
                VALUES (:c, :d, :a)""").param("c", code).param("d", descriptionVi).param("a", applicationId).update();
        return findByCode(code).orElseThrow();
    }

    @Override
    public void updateDescription(String code, String descriptionVi) {
        jdbc.sql("UPDATE identity.permission SET description_vi = :d, updated_at = now() WHERE permission_code = :c")
                .param("d", descriptionVi).param("c", code).update();
    }

    @Override
    public void delete(String code) {
        jdbc.sql("DELETE FROM identity.permission WHERE permission_code = :c").param("c", code).update();
    }

    @Override
    public java.util.Map<String, Integer> activeRoleCounts() {
        java.util.Map<String, Integer> counts = new java.util.HashMap<>();
        jdbc.sql("""
                SELECT p.permission_code, count(*) AS n FROM identity.role_permission rp
                JOIN identity.permission p ON p.id = rp.permission_id JOIN identity.role r ON r.id = rp.role_id
                WHERE r.status = 'ACTIVE' GROUP BY p.permission_code""")
                .query((rs, n) -> java.util.Map.entry(rs.getString(1), rs.getInt(2))).list()
                .forEach(e -> counts.put(e.getKey(), e.getValue()));
        return counts;
    }

    @Override
    public boolean inAnyRole(String code) {
        return jdbc.sql("""
                SELECT EXISTS (SELECT 1 FROM identity.role_permission rp JOIN identity.permission p ON p.id = rp.permission_id
                               WHERE p.permission_code = :c)""").param("c", code).query(Boolean.class).single();
    }

    static Permission map(ResultSet rs) throws SQLException {
        var updated = rs.getTimestamp("updated_at");
        return new Permission(rs.getInt("id"), rs.getString("permission_code"), rs.getString("app_code"),
                rs.getString("description_vi"), updated == null ? null : updated.toInstant());
    }
}
