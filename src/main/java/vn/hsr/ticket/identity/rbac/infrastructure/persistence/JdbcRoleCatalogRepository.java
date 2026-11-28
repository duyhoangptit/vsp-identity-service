package vn.hsr.ticket.identity.rbac.infrastructure.persistence;

import java.util.HashMap;
import java.util.List;
import java.util.Map;
import java.util.Optional;
import java.util.Set;
import java.util.UUID;
import org.springframework.jdbc.core.simple.JdbcClient;
import vn.hsr.ticket.identity.rbac.domain.Role;
import vn.hsr.ticket.identity.rbac.domain.RoleCatalogRepository;

public class JdbcRoleCatalogRepository implements RoleCatalogRepository {

    private final JdbcClient jdbc;
    private final JdbcRoleRepository roles;

    public JdbcRoleCatalogRepository(JdbcClient jdbc) {
        this.jdbc = jdbc;
        this.roles = new JdbcRoleRepository(jdbc);
    }

    @Override
    public Role insert(int tenantId, String code, String nameVi, String application, boolean sensitive,
                       List<String> requiredScopeKeys, UUID by) {
        int id = jdbc.sql("""
                INSERT INTO identity.role (tenant_id, role_code, name_vi, is_system, is_sensitive, required_scope_keys,
                                           application_id, updated_by_user_id)
                SELECT :t, :c, :n, false, :s, :k, a.id, :by FROM identity.application a WHERE a.app_code = :app
                RETURNING id""").param("t", tenantId).param("c", code).param("n", nameVi).param("s", sensitive)
                .param("k", requiredScopeKeys.toArray(String[]::new)).param("app", application).param("by", by)
                .query(Integer.class).single();
        return roles.findById(id).orElseThrow();
    }

    @Override
    public Optional<Role> lockByCode(int tenantId, String code) {
        return jdbc.sql("SELECT id FROM identity.role WHERE tenant_id = :t AND role_code = :c FOR UPDATE")
                .param("t", tenantId).param("c", code).query(Integer.class).optional().flatMap(roles::findById);
    }

    @Override
    public void update(int roleId, String nameVi, boolean sensitive, List<String> requiredScopeKeys, UUID by) {
        jdbc.sql("""
                UPDATE identity.role SET name_vi = :n, is_sensitive = :s, required_scope_keys = :k,
                    version = version + 1, updated_at = now(), updated_by_user_id = :by WHERE id = :id""")
                .param("n", nameVi).param("s", sensitive).param("k", requiredScopeKeys.toArray(String[]::new))
                .param("by", by).param("id", roleId).update();
    }

    @Override
    public void replacePermissions(int roleId, Set<String> permissionCodes) {
        String[] codes = permissionCodes.toArray(String[]::new);
        jdbc.sql("""
                DELETE FROM identity.role_permission rp USING identity.permission p
                WHERE rp.role_id = :r AND p.id = rp.permission_id AND NOT (p.permission_code = ANY(:codes))""")
                .param("r", roleId).param("codes", codes).update();
        jdbc.sql("""
                INSERT INTO identity.role_permission (role_id, permission_id)
                SELECT :r, p.id FROM identity.permission p WHERE p.permission_code = ANY(:codes)
                ON CONFLICT DO NOTHING""").param("r", roleId).param("codes", codes).update();
    }

    @Override
    public void archive(int roleId, UUID by) {
        jdbc.sql("""
                UPDATE identity.role SET status = 'ARCHIVED', version = version + 1, updated_at = now(),
                    updated_by_user_id = :by WHERE id = :id""").param("by", by).param("id", roleId).update();
    }

    @Override
    public Map<Integer, Integer> holderCounts(int tenantId) {
        Map<Integer, Integer> counts = new HashMap<>();
        jdbc.sql("""
                SELECT ur.role_id, count(*) FROM identity.user_role ur JOIN identity.role r ON r.id = ur.role_id
                WHERE r.tenant_id = :t AND ur.status <> 'REVOKED' GROUP BY ur.role_id""").param("t", tenantId)
                .query((rs, n) -> Map.entry(rs.getInt(1), rs.getInt(2))).list()
                .forEach(e -> counts.put(e.getKey(), e.getValue()));
        return counts;
    }

    @Override
    public boolean hasPendingRequest(int roleId) {
        return jdbc.sql("""
                SELECT EXISTS (SELECT 1 FROM identity.role_assignment_request WHERE role_id = :r AND status = 'PENDING')""")
                .param("r", roleId).query(Boolean.class).single();
    }
}
