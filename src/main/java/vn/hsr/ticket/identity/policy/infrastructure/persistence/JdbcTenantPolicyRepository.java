package vn.hsr.ticket.identity.policy.infrastructure.persistence;

import java.sql.ResultSet;
import java.sql.SQLException;
import java.sql.Timestamp;
import java.util.List;
import java.util.Optional;
import java.util.UUID;
import org.slf4j.Logger;
import org.slf4j.LoggerFactory;
import org.springframework.dao.DuplicateKeyException;
import org.springframework.jdbc.core.simple.JdbcClient;
import vn.hsr.ticket.identity.policy.api.TenantPolicy;
import vn.hsr.ticket.identity.policy.domain.PolicyFormatException;
import vn.hsr.ticket.identity.policy.domain.PolicyParserPort;
import vn.hsr.ticket.identity.policy.domain.StoredPolicy;
import vn.hsr.ticket.identity.policy.domain.TenantPolicyRepository;
import vn.hsr.ticket.identity.shared.kernel.DomainException;
import vn.hsr.ticket.identity.shared.kernel.IdentityError;

public class JdbcTenantPolicyRepository implements TenantPolicyRepository {

    private static final Logger LOG = LoggerFactory.getLogger(JdbcTenantPolicyRepository.class);
    private static final String COLUMNS = "version, status, created_by_user_id, created_at, effective_from";
    private static final String ACTIVE = "SELECT " + COLUMNS + ", policy_yaml FROM identity.tenant_policy "
            + "WHERE tenant_id = :tenantId AND status = 'ACTIVE'";

    private final JdbcClient jdbc;
    private final PolicyParserPort parser;

    public JdbcTenantPolicyRepository(JdbcClient jdbc, PolicyParserPort parser) {
        this.jdbc = jdbc;
        this.parser = parser;
    }

    @Override
    public Optional<TenantPolicy> findActive(int tenantId, TenantPolicy base) {
        return findActiveDocument(tenantId).map(p -> {
            try {
                return parser.parse(p.yaml(), p.version(), base);
            } catch (PolicyFormatException e) {
                LOG.error("Policy ACTIVE của tenant {} version {} không hợp lệ: {}", tenantId, p.version(),
                        e.getMessage());
                throw e;
            }
        });
    }

    @Override
    public Optional<StoredPolicy> findActiveDocument(int tenantId) {
        return jdbc.sql(ACTIVE).param("tenantId", tenantId).query((rs, n) -> map(rs, true)).optional();
    }

    @Override
    public Optional<StoredPolicy> lockActive(int tenantId) {
        return jdbc.sql(ACTIVE + " FOR UPDATE").param("tenantId", tenantId).query((rs, n) -> map(rs, true)).optional();
    }

    @Override
    public Optional<StoredPolicy> findVersion(int tenantId, int version) {
        return jdbc.sql("SELECT " + COLUMNS + ", policy_yaml FROM identity.tenant_policy "
                        + "WHERE tenant_id = :tenantId AND version = :version")
                .param("tenantId", tenantId).param("version", version)
                .query((rs, n) -> map(rs, true)).optional();
    }

    @Override
    public List<StoredPolicy> history(int tenantId) {
        return jdbc.sql("SELECT " + COLUMNS + " FROM identity.tenant_policy WHERE tenant_id = :tenantId "
                        + "ORDER BY version DESC")
                .param("tenantId", tenantId).query((rs, n) -> map(rs, false)).list();
    }

    @Override
    public int maxVersion(int tenantId) {
        return jdbc.sql("SELECT COALESCE(MAX(version), 0) FROM identity.tenant_policy WHERE tenant_id = :tenantId")
                .param("tenantId", tenantId).query(Integer.class).single();
    }

    @Override
    public void activate(int tenantId, StoredPolicy policy) {
        jdbc.sql("UPDATE identity.tenant_policy SET status = 'ARCHIVED' "
                        + "WHERE tenant_id = :tenantId AND status = 'ACTIVE'")
                .param("tenantId", tenantId).update();
        try {
            jdbc.sql("INSERT INTO identity.tenant_policy (tenant_id, version, policy_yaml, status, effective_from, "
                            + "created_by_user_id, created_at) "
                            + "VALUES (:tenantId, :version, :yaml, 'ACTIVE', :effectiveFrom, :createdBy, :createdAt)")
                    .param("tenantId", tenantId)
                    .param("version", policy.version())
                    .param("yaml", policy.yaml())
                    .param("effectiveFrom", Timestamp.from(policy.effectiveFrom()))
                    .param("createdBy", policy.createdBy())
                    .param("createdAt", Timestamp.from(policy.createdAt()))
                    .update();
        } catch (DuplicateKeyException e) {
            // Lượt công bố khác vừa ghi cùng version (tenant chưa có dòng ACTIVE để khoá).
            throw new DomainException(IdentityError.VERSION_CONFLICT);
        }
    }

    private static StoredPolicy map(ResultSet rs, boolean withYaml) throws SQLException {
        Timestamp effectiveFrom = rs.getTimestamp("effective_from");
        return new StoredPolicy(rs.getInt("version"), rs.getString("status"),
                withYaml ? rs.getString("policy_yaml") : null, rs.getObject("created_by_user_id", UUID.class),
                rs.getTimestamp("created_at").toInstant(), effectiveFrom == null ? null : effectiveFrom.toInstant());
    }
}
