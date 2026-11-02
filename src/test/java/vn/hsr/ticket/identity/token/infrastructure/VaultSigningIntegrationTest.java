package vn.hsr.ticket.identity.token.infrastructure;

import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.assertThatThrownBy;

import com.nimbusds.jose.crypto.ECDSAVerifier;
import com.nimbusds.jose.jwk.ECKey;
import com.nimbusds.jwt.SignedJWT;
import java.time.Duration;
import java.time.Instant;
import java.util.List;
import java.util.Map;
import java.util.UUID;
import java.util.function.Supplier;
import org.flywaydb.core.Flyway;
import org.junit.jupiter.api.BeforeAll;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;
import org.springframework.http.MediaType;
import org.springframework.jdbc.core.simple.JdbcClient;
import org.springframework.jdbc.datasource.DataSourceTransactionManager;
import org.springframework.jdbc.datasource.DriverManagerDataSource;
import org.springframework.transaction.support.TransactionTemplate;
import org.springframework.web.client.RestClient;
import org.testcontainers.containers.GenericContainer;
import org.testcontainers.containers.wait.strategy.Wait;
import org.testcontainers.junit.jupiter.Container;
import org.testcontainers.junit.jupiter.Testcontainers;
import org.testcontainers.postgresql.PostgreSQLContainer;
import vn.hsr.ticket.identity.policy.application.TenantQueryService;
import vn.hsr.ticket.identity.policy.infrastructure.persistence.JdbcTenantRepository;
import vn.hsr.ticket.identity.shared.kernel.DomainException;
import vn.hsr.ticket.identity.shared.kernel.IdentityError;
import vn.hsr.ticket.identity.shared.port.UnitOfWorkPort;
import vn.hsr.ticket.identity.support.Fakes;
import vn.hsr.ticket.identity.token.api.SigningKeyAdminApi.SigningKeyView;
import vn.hsr.ticket.identity.token.application.SigningKeyService;
import vn.hsr.ticket.identity.token.domain.AccessClaims;
import vn.hsr.ticket.identity.token.domain.KeyRotationTimings;
import vn.hsr.ticket.identity.token.domain.SigningKey;
import vn.hsr.ticket.identity.token.infrastructure.jwt.DatabaseSigningKeyProvider;
import vn.hsr.ticket.identity.token.infrastructure.jwt.NimbusAccessTokenIssuer;
import vn.hsr.ticket.identity.token.infrastructure.persistence.JdbcSigningKeyRepository;
import vn.hsr.ticket.identity.token.infrastructure.vault.VaultTokenSource;
import vn.hsr.ticket.identity.token.infrastructure.vault.VaultTransitClient;
import vn.hsr.ticket.identity.token.infrastructure.vault.VaultTransitJwsSigner;

/**
 * Xoay khoá đầu-cuối trên PostgreSQL và Vault thật: job tạo khoá ở Vault Transit, token ký trong Vault xác minh được bằng
 * JWKS, xoay khoá giữ token cũ hợp lệ tới khi khoá cũ RETIRED.
 */
@Testcontainers
class VaultSigningIntegrationTest {

    private static final String ROOT_TOKEN = "it-root";
    private static final String STAFF = "ticket-staff";

    @Container
    static final PostgreSQLContainer PG = new PostgreSQLContainer("postgres:16-alpine");

    @Container
    static final GenericContainer<?> VAULT = new GenericContainer<>("hashicorp/vault:1.17")
            .withEnv("VAULT_DEV_ROOT_TOKEN_ID", ROOT_TOKEN)
            .withEnv("VAULT_DEV_LISTEN_ADDRESS", "0.0.0.0:8200")
            .withExposedPorts(8200)
            .waitingFor(Wait.forHttp("/v1/sys/health").forStatusCode(200));

    private static JdbcClient jdbc;
    private static UnitOfWorkPort uow;
    private static RestClient http;

    private final Fakes.MutableClock clock = new Fakes.MutableClock();
    private final KeyRotationTimings timings = KeyRotationTimings.of(Duration.ofSeconds(30), Duration.ofDays(90));
    private VaultTransitClient vault;
    private SigningKeyService keys;
    private DatabaseSigningKeyProvider provider;
    private NimbusAccessTokenIssuer issuer;

    @BeforeAll
    static void setUp() {
        var dataSource = new DriverManagerDataSource(PG.getJdbcUrl(), PG.getUsername(), PG.getPassword());
        Flyway.configure().dataSource(dataSource)
                .locations("filesystem:src/main/resources/db/migration/platform",
                        "filesystem:src/main/resources/db/migration/identity")
                .schemas("identity").table("flyway_schema_history_identity")
                .load().migrate();
        jdbc = JdbcClient.create(dataSource);
        var tx = new TransactionTemplate(new DataSourceTransactionManager(dataSource));
        uow = new UnitOfWorkPort() {
            @Override
            public <T> T execute(Supplier<T> work) {
                return tx.execute(status -> work.get());
            }
        };
        http = RestClient.builder().baseUrl("http://" + VAULT.getHost() + ":" + VAULT.getMappedPort(8200)).build();
        http.post().uri("/v1/sys/mounts/transit").header("X-Vault-Token", ROOT_TOKEN)
                .contentType(MediaType.APPLICATION_JSON).body(Map.of("type", "transit")).retrieve().toBodilessEntity();
    }

    @BeforeEach
    void wire() {
        jdbc.sql("TRUNCATE identity.signing_key").update();
        // Mỗi test một tiền tố tên khoá: khoá Transit không xoá được giữa các test.
        String prefix = "it-" + UUID.randomUUID().toString().substring(0, 8) + "-";
        vault = new VaultTransitClient(http, VaultTokenSource.fixed(ROOT_TOKEN), "transit", prefix);
        var repository = new JdbcSigningKeyRepository(jdbc);
        var tenants = new TenantQueryService(new JdbcTenantRepository(jdbc), clock, Duration.ofSeconds(60));
        keys = new SigningKeyService(repository, vault, tenants, new Fakes.CapturingOutbox(), uow, clock, timings);
        provider = new DatabaseSigningKeyProvider(repository, tenants, ref -> new VaultTransitJwsSigner(vault, ref),
                clock, Duration.ofSeconds(30));
        issuer = new NimbusAccessTokenIssuer(provider);
    }

    private String token() {
        Instant now = clock.instant();
        return issuer.issue(STAFF, new AccessClaims("http://localhost:8080/t/ticket-staff", UUID.randomUUID(),
                UUID.randomUUID(), "BO", "2", List.of("fed", "mfa"), now, now, now.plusSeconds(900), "jti-1"));
    }

    /** Xác minh như gateway: tìm khoá theo kid trong JWKS hiện tại của realm. */
    private boolean verifiesWithJwks(String token) throws Exception {
        SignedJWT jwt = SignedJWT.parse(token);
        return provider.publicKeys(STAFF).stream()
                .filter(k -> k.getKeyID().equals(jwt.getHeader().getKeyID()))
                .findFirst()
                .map(k -> {
                    try {
                        return jwt.verify(new ECDSAVerifier(k));
                    } catch (Exception e) {
                        throw new IllegalStateException(e);
                    }
                })
                .orElse(false);
    }

    private void advance(Duration by) {
        clock.advance(by);
        assertThat(keys.advanceAll()).isEmpty();
    }

    @Test
    void job_tao_khoa_o_vault_va_token_ky_trong_vault_xac_minh_duoc_bang_jwks() throws Exception {
        assertThat(keys.advanceAll()).isEmpty();

        String token = token();

        SignedJWT jwt = SignedJWT.parse(token);
        assertThat(jwt.getHeader().getKeyID()).endsWith("ticket-staff-v1");
        assertThat(verifiesWithJwks(token)).isTrue();
        assertThat(jdbc.sql("SELECT private_key_ref FROM identity.signing_key WHERE kid = :kid")
                .param("kid", jwt.getHeader().getKeyID()).query(String.class).single())
                .startsWith("vault-transit:").endsWith(":1");
        // Không có khoá riêng nào trong DB hay trong JWKS.
        assertThat(provider.publicKeys(STAFF)).noneMatch(ECKey::isPrivate);
    }

    @Test
    void xoay_khoa_token_cu_van_hop_le_toi_khi_khoa_cu_bi_go() throws Exception {
        keys.advanceAll();
        String before = token();

        SigningKeyView pending = keys.rotate(STAFF, UUID.randomUUID());
        assertThat(pending.kid()).endsWith("ticket-staff-v2");
        clock.advance(Duration.ofSeconds(30));
        // Khoá mới đã vào JWKS nhưng chưa ký.
        assertThat(provider.publicKeys(STAFF)).extracting(ECKey::getKeyID).contains(pending.kid());
        assertThat(SignedJWT.parse(token()).getHeader().getKeyID()).isNotEqualTo(pending.kid());

        advance(timings.publishLead());
        clock.advance(Duration.ofSeconds(30));
        String after = token();

        assertThat(SignedJWT.parse(after).getHeader().getKeyID()).isEqualTo(pending.kid());
        assertThat(verifiesWithJwks(after)).isTrue();
        assertThat(verifiesWithJwks(before)).isTrue();

        advance(timings.verifyTail());
        clock.advance(Duration.ofSeconds(30));
        assertThat(verifiesWithJwks(before)).isFalse();
        assertThat(verifiesWithJwks(after)).isTrue();
        assertThat(jdbc.sql("SELECT k.status FROM identity.signing_key k JOIN identity.tenant t ON t.id = k.tenant_id "
                        + "WHERE t.tenant_code = 'ticket-staff' ORDER BY k.id").query(String.class).list())
                .containsExactly("RETIRED", "ACTIVE");
    }

    @Test
    void moi_realm_toi_da_mot_khoa_cho_trong_db() {
        int tenantId = jdbc.sql("SELECT id FROM identity.tenant WHERE tenant_code = 'ticket-staff'")
                .query(Integer.class).single();
        var repository = new JdbcSigningKeyRepository(jdbc);
        repository.insert(new SigningKey(tenantId, "k-1", "pem", "ref", SigningKey.Status.PENDING, Instant.EPOCH,
                Instant.EPOCH, null, null));

        assertThatThrownBy(() -> repository.insert(new SigningKey(tenantId, "k-2", "pem", "ref",
                SigningKey.Status.PENDING, Instant.EPOCH, Instant.EPOCH, null, null)))
                .satisfies(e -> assertThat(((DomainException) e).error()).isEqualTo(IdentityError.VERSION_CONFLICT));
    }

    @Test
    void token_vault_sai_thi_tra_503_khong_lo_chi_tiet() {
        var broken = new VaultTransitClient(http, VaultTokenSource.fixed("sai"), "transit", "it-broken-");

        assertThatThrownBy(() -> broken.createVersion(STAFF))
                .satisfies(e -> assertThat(((DomainException) e).error())
                        .isEqualTo(IdentityError.DEPENDENCY_UNAVAILABLE));
        assertThatThrownBy(() -> broken.sign("vault-transit:it-broken-ticket-staff:1", new byte[] {1}))
                .satisfies(e -> assertThat(((DomainException) e).error())
                        .isEqualTo(IdentityError.DEPENDENCY_UNAVAILABLE));
    }

    /** Policy thật của service, đọc từ deploy/local/vault-init.sh để test không lệch với script. */
    private static String identitySigningPolicy() throws Exception {
        String script = java.nio.file.Files.readString(java.nio.file.Path.of("deploy/local/vault-init.sh"));
        int start = script.indexOf("<<POLICY\n") + "<<POLICY\n".length();
        return script.substring(start, script.indexOf("\nPOLICY", start));
    }

    @SuppressWarnings("unchecked")
    @Test
    void policy_cua_service_du_de_tao_xoay_ky_nhung_khong_doi_cau_hinh_hay_export_khoa() throws Exception {
        http.post().uri("/v1/sys/mounts/identity-transit").header("X-Vault-Token", ROOT_TOKEN)
                .contentType(MediaType.APPLICATION_JSON).body(Map.of("type", "transit")).retrieve().toBodilessEntity();
        http.put().uri("/v1/sys/policies/acl/identity-signing").header("X-Vault-Token", ROOT_TOKEN)
                .contentType(MediaType.APPLICATION_JSON).body(Map.of("policy", identitySigningPolicy()))
                .retrieve().toBodilessEntity();
        Map<String, Object> created = http.post().uri("/v1/auth/token/create").header("X-Vault-Token", ROOT_TOKEN)
                .contentType(MediaType.APPLICATION_JSON).body(Map.of("policies", List.of("identity-signing")))
                .retrieve().body(Map.class);
        String serviceToken = (String) ((Map<String, Object>) created.get("auth")).get("client_token");
        var service = new VaultTransitClient(http, VaultTokenSource.fixed(serviceToken), "identity-transit",
                "identity-jwt-");

        var first = service.createVersion(STAFF);
        var second = service.createVersion(STAFF);
        assertThat(second.privateKeyRef()).endsWith(":2");
        assertThat(service.sign(first.privateKeyRef(), "header.payload".getBytes())).hasSize(64);

        String key = "/v1/identity-transit/keys/identity-jwt-" + STAFF;
        for (Runnable forbidden : List.<Runnable>of(
                () -> http.post().uri(key + "/config").header("X-Vault-Token", serviceToken)
                        .contentType(MediaType.APPLICATION_JSON).body(Map.of("exportable", true))
                        .retrieve().toBodilessEntity(),
                () -> http.post().uri(key + "/config").header("X-Vault-Token", serviceToken)
                        .contentType(MediaType.APPLICATION_JSON).body(Map.of("deletion_allowed", true))
                        .retrieve().toBodilessEntity(),
                () -> http.post().uri(key + "/trim").header("X-Vault-Token", serviceToken)
                        .contentType(MediaType.APPLICATION_JSON).body(Map.of("min_available_version", 2))
                        .retrieve().toBodilessEntity(),
                () -> http.get().uri("/v1/identity-transit/export/signing-key/identity-jwt-" + STAFF)
                        .header("X-Vault-Token", serviceToken).retrieve().toBodilessEntity(),
                () -> http.delete().uri(key).header("X-Vault-Token", serviceToken).retrieve().toBodilessEntity())) {
            assertThatThrownBy(forbidden::run).isInstanceOfSatisfying(
                    org.springframework.web.client.RestClientResponseException.class,
                    e -> assertThat(e.getStatusCode().value()).isEqualTo(403));
        }
        // Ghi lại lên khoá đã có kèm exportable=true (được phép vì cần để tạo khoá) không đổi được cấu hình.
        http.post().uri(key).header("X-Vault-Token", serviceToken).contentType(MediaType.APPLICATION_JSON)
                .body(Map.of("type", "ecdsa-p256", "exportable", true)).retrieve().toBodilessEntity();
        Map<String, Object> data = (Map<String, Object>) http.get().uri(key).header("X-Vault-Token", ROOT_TOKEN)
                .retrieve().body(Map.class).get("data");
        assertThat(data).containsEntry("exportable", false).containsEntry("deletion_allowed", false);
    }
}
