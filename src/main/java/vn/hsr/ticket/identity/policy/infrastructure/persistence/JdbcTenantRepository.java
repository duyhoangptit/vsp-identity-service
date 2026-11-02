package vn.hsr.ticket.identity.policy.infrastructure.persistence;

import java.util.Optional;
import org.springframework.jdbc.core.simple.JdbcClient;
import vn.hsr.ticket.identity.policy.domain.RealmType;
import vn.hsr.ticket.identity.policy.domain.Tenant;
import vn.hsr.ticket.identity.policy.domain.TenantRepository;

public class JdbcTenantRepository implements TenantRepository {

    private static final String SELECT = "SELECT id, tenant_code, realm_type, issuer, status FROM identity.tenant ";

    private final JdbcClient jdbc;

    public JdbcTenantRepository(JdbcClient jdbc) {
        this.jdbc = jdbc;
    }

    @Override
    public Optional<Tenant> findByCode(String code) {
        return jdbc.sql(SELECT + "WHERE tenant_code = :code").param("code", code)
                .query((rs, n) -> map(rs)).optional();
    }

    @Override
    public Optional<Tenant> findById(int id) {
        return jdbc.sql(SELECT + "WHERE id = :id").param("id", id).query((rs, n) -> map(rs)).optional();
    }

    @Override
    public java.util.List<Tenant> findAllActive() {
        return jdbc.sql(SELECT + "WHERE status = 'ACTIVE' ORDER BY id").query((rs, n) -> map(rs)).list();
    }

    private static Tenant map(java.sql.ResultSet rs) throws java.sql.SQLException {
        return new Tenant(rs.getInt("id"), rs.getString("tenant_code"), RealmType.valueOf(rs.getString("realm_type")),
                rs.getString("issuer"), "ACTIVE".equals(rs.getString("status")));
    }
}
