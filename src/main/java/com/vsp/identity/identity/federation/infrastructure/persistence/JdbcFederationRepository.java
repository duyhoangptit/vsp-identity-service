package com.vsp.identity.federation.infrastructure.persistence;

import java.sql.Array;
import java.util.Arrays;
import java.util.List;
import java.util.Map;
import java.util.Optional;
import java.util.UUID;
import org.springframework.jdbc.core.simple.JdbcClient;
import tools.jackson.core.type.TypeReference;
import tools.jackson.databind.json.JsonMapper;
import com.vsp.identity.federation.api.FederatedLinkView;
import com.vsp.identity.federation.api.IdpConfigView;
import com.vsp.identity.federation.domain.FederationRepository;

public class JdbcFederationRepository implements FederationRepository {

    private static final TypeReference<Map<String, String>> MAPPING = new TypeReference<>() { };

    private final JdbcClient jdbc;
    private final JsonMapper json;

    public JdbcFederationRepository(JdbcClient jdbc, JsonMapper json) {
        this.jdbc = jdbc;
        this.json = json;
    }

    @Override
    public Optional<IdpConfigView> findIdp(int tenantId, String providerCode) {
        return jdbc.sql("""
                SELECT * FROM identity.idp_config
                WHERE tenant_id = :t AND provider_code = :p AND channel_code IS NULL AND is_enabled
                """).param("t", tenantId).param("p", providerCode).query((rs, n) -> idp(rs)).optional();
    }

    @Override
    public Optional<IdpConfigView> findPartnerIdp(int tenantId, String channelCode) {
        return jdbc.sql("""
                SELECT * FROM identity.idp_config
                WHERE tenant_id = :t AND provider_code = 'PARTNER_OIDC' AND channel_code = :c AND is_enabled
                """).param("t", tenantId).param("c", channelCode).query((rs, n) -> idp(rs)).optional();
    }

    private IdpConfigView idp(java.sql.ResultSet rs) throws java.sql.SQLException {
        Array scopes = rs.getArray("scopes");
        return new IdpConfigView(rs.getString("provider_code"), rs.getString("client_id"),
                rs.getString("client_secret_ref"), rs.getString("issuer_url"),
                Arrays.asList((String[]) scopes.getArray()),
                json.readValue(rs.getString("attribute_mapping"), MAPPING), rs.getString("channel_code"));
    }

    @Override
    public Optional<UUID> findUser(int tenantId, String providerCode, String issuer, String subject) {
        return jdbc.sql("""
                SELECT user_id FROM identity.federated_identity
                WHERE tenant_id = :t AND provider_code = :p AND issuer = :i AND provider_subject = :s
                """).param("t", tenantId).param("p", providerCode).param("i", issuer).param("s", subject)
                .query(UUID.class).optional();
    }

    @Override
    public void link(int tenantId, UUID userId, String providerCode, String issuer, String subject) {
        jdbc.sql("""
                INSERT INTO identity.federated_identity (tenant_id, user_id, provider_code, issuer, provider_subject,
                    is_email_verified_by_idp)
                VALUES (:t, :u, :p, :i, :s, false)
                """).param("t", tenantId).param("u", userId).param("p", providerCode).param("i", issuer)
                .param("s", subject).update();
    }

    @Override
    public void touch(int tenantId, String providerCode, String issuer, String subject) {
        jdbc.sql("""
                UPDATE identity.federated_identity SET last_login_at = now()
                WHERE tenant_id = :t AND provider_code = :p AND issuer = :i AND provider_subject = :s
                """).param("t", tenantId).param("p", providerCode).param("i", issuer).param("s", subject).update();
    }

    @Override
    public List<FederatedLinkView> listLinks(int tenantId, String providerCode) {
        return jdbc.sql("""
                SELECT user_id, issuer, provider_subject FROM identity.federated_identity
                WHERE tenant_id = :t AND provider_code = :p ORDER BY user_id
                """).param("t", tenantId).param("p", providerCode)
                .query((rs, n) -> new FederatedLinkView(rs.getObject("user_id", UUID.class), rs.getString("issuer"),
                        rs.getString("provider_subject"))).list();
    }

    @Override
    public boolean isLinked(UUID userId, String providerCode) {
        return jdbc.sql("SELECT count(*) FROM identity.federated_identity WHERE user_id = :u AND provider_code = :p")
                .param("u", userId).param("p", providerCode).query(Long.class).single() > 0;
    }

    @Override
    public List<String> providersOf(UUID userId) {
        return jdbc.sql("""
                SELECT DISTINCT provider_code FROM identity.federated_identity WHERE user_id = :u ORDER BY provider_code
                """).param("u", userId).query(String.class).list();
    }

    @Override
    public void unlinkAll(UUID userId) {
        jdbc.sql("DELETE FROM identity.federated_identity WHERE user_id = :u").param("u", userId).update();
    }
}
