package vn.hsr.ticket.identity.policy.infrastructure.persistence;

import java.sql.ResultSet;
import java.sql.SQLException;
import java.sql.Timestamp;
import java.time.Instant;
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
    private static final String COLUMNS = "version, status, base_version, created_by_user_id, created_at, "
            + "decided_by_user_id, decided_at";
    private static final String WITH_YAML = "SELECT " + COLUMNS + ", policy_yaml FROM identity.tenant_policy ";
    private static final String ACTIVE = WITH_YAML + "WHERE tenant_id = :tenantId AND status = 'ACTIVE'";
    private static final String VERSION = WITH_YAML + "WHERE tenant_id = :tenantId AND version = :version";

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
        return jdbc.sql(VERSION).param("tenantId", tenantId).param("version", version)
                .query((rs, n) -> map(rs, true)).optional();
    }

    @Override
    public Optional<StoredPolicy> lockVersion(int tenantId, int version) {
        return jdbc.sql(VERSION + " FOR UPDATE").param("tenantId", tenantId).param("version", version)
                .query((rs, n) -> map(rs, true)).optional();
    }

    @Override
    public Optional<StoredPolicy> findDraft(int tenantId) {
        return jdbc.sql(WITH_YAML + "WHERE tenant_id = :tenantId AND status = 'DRAFT'").param("tenantId", tenantId)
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
    public void insertDraft(int tenantId, StoredPolicy draft) {
        try {
            jdbc.sql("INSERT INTO identity.tenant_policy (tenant_id, version, policy_yaml, status, base_version, "
                            + "created_by_user_id, created_at) "
                            + "VALUES (:tenantId, :version, :yaml, 'DRAFT', :baseVersion, :createdBy, :createdAt)")
                    .param("tenantId", tenantId)
                    .param("version", draft.version())
                    .param("yaml", draft.yaml())
                    .param("baseVersion", draft.baseVersion())
                    .param("createdBy", draft.createdBy())
                    .param("createdAt", Timestamp.from(draft.createdAt()))
                    .update();
        } catch (DuplicateKeyException e) {
            // Lượt đề xuất khác vừa ghi cùng version hoặc vừa tạo bản chờ duyệt.
            throw new DomainException(IdentityError.VERSION_CONFLICT);
        }
    }

    @Override
    public void activateDraft(int tenantId, int version, UUID approvedBy, Instant at) {
        jdbc.sql("UPDATE identity.tenant_policy SET status = 'ARCHIVED' "
                        + "WHERE tenant_id = :tenantId AND status = 'ACTIVE'")
                .param("tenantId", tenantId).update();
        decide(tenantId, version, "ACTIVE", approvedBy, at);
    }

    @Override
    public void rejectDraft(int tenantId, int version, UUID rejectedBy, Instant at) {
        decide(tenantId, version, "REJECTED", rejectedBy, at);
    }

    private void decide(int tenantId, int version, String status, UUID by, Instant at) {
        String effectiveFrom = "ACTIVE".equals(status) ? ", effective_from = :at" : "";
        int updated = jdbc.sql("UPDATE identity.tenant_policy SET status = :status, decided_by_user_id = :by, "
                        + "decided_at = :at" + effectiveFrom + " "
                        + "WHERE tenant_id = :tenantId AND version = :version AND status = 'DRAFT'")
                .param("status", status).param("by", by).param("at", Timestamp.from(at))
                .param("tenantId", tenantId).param("version", version)
                .update();
        if (updated != 1) {
            throw new DomainException(IdentityError.VERSION_CONFLICT);
        }
    }

    private static StoredPolicy map(ResultSet rs, boolean withYaml) throws SQLException {
        Timestamp decidedAt = rs.getTimestamp("decided_at");
        return new StoredPolicy(rs.getInt("version"), rs.getString("status"),
                withYaml ? rs.getString("policy_yaml") : null, rs.getObject("base_version", Integer.class),
                rs.getObject("created_by_user_id", UUID.class), rs.getTimestamp("created_at").toInstant(),
                rs.getObject("decided_by_user_id", UUID.class), decidedAt == null ? null : decidedAt.toInstant());
    }
}
