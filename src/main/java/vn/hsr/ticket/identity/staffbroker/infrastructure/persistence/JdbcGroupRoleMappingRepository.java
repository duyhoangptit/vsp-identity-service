package vn.hsr.ticket.identity.staffbroker.infrastructure.persistence;

import java.util.HashSet;
import java.util.List;
import java.util.Set;
import org.springframework.jdbc.core.simple.JdbcClient;
import vn.hsr.ticket.identity.staffbroker.domain.GroupRoleMappingRepository;

public class JdbcGroupRoleMappingRepository implements GroupRoleMappingRepository {

    private final JdbcClient jdbc;

    public JdbcGroupRoleMappingRepository(JdbcClient jdbc) {
        this.jdbc = jdbc;
    }

    @Override
    public Set<String> autoGrantRoleCodes(int tenantId, List<String> groups) {
        if (groups.isEmpty()) {
            return Set.of();
        }
        return new HashSet<>(jdbc.sql("""
                SELECT r.role_code FROM identity.staff_group_role_mapping m
                JOIN identity.role r ON r.id = m.role_id
                WHERE m.tenant_id = :t AND m.is_auto_grant AND m.idp_group IN (:groups)
                  AND NOT r.is_sensitive AND cardinality(r.required_scope_keys) = 0
                """).param("t", tenantId).param("groups", groups).query(String.class).list());
    }
}
