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

    static Permission map(ResultSet rs) throws SQLException {
        var updated = rs.getTimestamp("updated_at");
        return new Permission(rs.getInt("id"), rs.getString("permission_code"), rs.getString("app_code"),
                rs.getString("description_vi"), updated == null ? null : updated.toInstant());
    }
}
