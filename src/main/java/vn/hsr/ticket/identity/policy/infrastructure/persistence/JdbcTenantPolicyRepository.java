package vn.hsr.ticket.identity.policy.infrastructure.persistence;

import java.util.Optional;
import org.slf4j.Logger;
import org.slf4j.LoggerFactory;
import org.springframework.jdbc.core.simple.JdbcClient;
import vn.hsr.ticket.identity.policy.api.TenantPolicy;
import vn.hsr.ticket.identity.policy.domain.PolicyFormatException;
import vn.hsr.ticket.identity.policy.domain.TenantPolicyRepository;
import vn.hsr.ticket.identity.policy.infrastructure.yaml.YamlPolicyParser;

public class JdbcTenantPolicyRepository implements TenantPolicyRepository {

    private static final Logger LOG = LoggerFactory.getLogger(JdbcTenantPolicyRepository.class);

    private record Row(int version, String yaml) {
    }

    private final JdbcClient jdbc;
    private final YamlPolicyParser parser;

    public JdbcTenantPolicyRepository(JdbcClient jdbc, YamlPolicyParser parser) {
        this.jdbc = jdbc;
        this.parser = parser;
    }

    @Override
    public Optional<TenantPolicy> findActive(int tenantId, TenantPolicy base) {
        Optional<Row> row = jdbc.sql("SELECT version, policy_yaml FROM identity.tenant_policy "
                        + "WHERE tenant_id = :tenantId AND status = 'ACTIVE'")
                .param("tenantId", tenantId)
                .query((rs, n) -> new Row(rs.getInt("version"), rs.getString("policy_yaml")))
                .optional();
        return row.map(r -> {
            try {
                return parser.parse(r.yaml(), r.version(), base);
            } catch (PolicyFormatException e) {
                LOG.error("Policy ACTIVE của tenant {} version {} không hợp lệ: {}", tenantId, r.version(),
                        e.getMessage());
                throw e;
            }
        });
    }
}
