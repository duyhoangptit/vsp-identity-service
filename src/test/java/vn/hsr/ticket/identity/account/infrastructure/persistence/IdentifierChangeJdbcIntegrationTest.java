package vn.hsr.ticket.identity.account.infrastructure.persistence;

import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.assertThatThrownBy;

import java.time.Instant;
import java.util.Map;
import java.util.UUID;
import org.flywaydb.core.Flyway;
import org.junit.jupiter.api.BeforeAll;
import org.junit.jupiter.api.Test;
import org.springframework.jdbc.core.simple.JdbcClient;
import org.springframework.jdbc.datasource.DriverManagerDataSource;
import org.testcontainers.junit.jupiter.Container;
import org.testcontainers.junit.jupiter.Testcontainers;
import org.testcontainers.postgresql.PostgreSQLContainer;
import vn.hsr.ticket.identity.account.domain.IdentifierType;
import vn.hsr.ticket.identity.account.domain.UserAccount;
import vn.hsr.ticket.identity.account.domain.UserIdentifier;
import vn.hsr.ticket.identity.shared.kernel.DomainException;
import vn.hsr.ticket.identity.shared.kernel.IdentityError;

/** Đổi định danh ghi xuống PostgreSQL thật: thay tại chỗ (kể cả phiên bản khoá), và chỉ mục duy nhất chặn tranh chấp. */
@Testcontainers
class IdentifierChangeJdbcIntegrationTest {

    @Container
    static final PostgreSQLContainer PG = new PostgreSQLContainer("postgres:16-alpine");

    private static JdbcClient jdbc;
    private static int tenant;
    private static final Instant NOW = Instant.parse("2026-10-25T00:00:00Z");

    @BeforeAll
    static void migrate() {
        var dataSource = new DriverManagerDataSource(PG.getJdbcUrl(), PG.getUsername(), PG.getPassword());
        Flyway.configure().dataSource(dataSource)
                .locations("filesystem:src/main/resources/db/migration/platform",
                        "filesystem:src/main/resources/db/migration/identity")
                .schemas("identity").table("flyway_schema_history_identity")
                .load().migrate();
        jdbc = JdbcClient.create(dataSource);
        tenant = jdbc.sql("SELECT id FROM identity.tenant WHERE tenant_code = 'ticket-customer'")
                .query(Integer.class).single();
    }

    private UUID create(JdbcUserAccountRepository accounts, byte[] phoneHash) {
        UUID id = UUID.randomUUID();
        accounts.save(UserAccount.registerWithVerifiedPhone(id, tenant,
                UserIdentifier.verified(UUID.randomUUID(), IdentifierType.PHONE, phoneHash, new byte[] {9}, 1, true, NOW),
                NOW));
        return id;
    }

    @Test
    void doi_so_thay_tai_cho_va_them_email() {
        var accounts = new JdbcUserAccountRepository(jdbc);
        UUID id = create(accounts, new byte[] {1, 1});

        UserAccount account = accounts.findById(id).orElseThrow();
        account.changeIdentifier(IdentifierType.PHONE, UUID.randomUUID(), new byte[] {1, 2}, new byte[] {8}, 2, NOW);
        account.changeIdentifier(IdentifierType.EMAIL, UUID.randomUUID(), new byte[] {3, 3}, new byte[] {7}, 2, NOW);
        accounts.save(account);

        Map<String, Object> phone = jdbc.sql("""
                SELECT value_hash, enc_key_version, is_primary FROM identity.user_identifier
                WHERE user_id = :u AND identifier_type = 'PHONE'
                """).param("u", id).query().singleRow();
        assertThat((byte[]) phone.get("value_hash")).containsExactly(1, 2);
        assertThat(((Number) phone.get("enc_key_version")).intValue()).isEqualTo(2);
        assertThat(phone.get("is_primary")).isEqualTo(true);
        assertThat(accounts.findByIdentifier(tenant, IdentifierType.PHONE, new byte[] {1, 1})).isEmpty();
        assertThat(accounts.findByIdentifier(tenant, IdentifierType.EMAIL, new byte[] {3, 3})).get()
                .extracting(UserAccount::id).isEqualTo(id);
    }

    @Test
    void hai_tai_khoan_doi_sang_cung_mot_so_thi_tai_khoan_sau_bao_ton_tai() {
        var accounts = new JdbcUserAccountRepository(jdbc);
        UUID first = create(accounts, new byte[] {5, 1});
        UUID second = create(accounts, new byte[] {5, 2});
        UserAccount a = accounts.findById(first).orElseThrow();
        UserAccount b = accounts.findById(second).orElseThrow();

        a.changeIdentifier(IdentifierType.PHONE, UUID.randomUUID(), new byte[] {5, 9}, new byte[] {1}, 1, NOW);
        accounts.save(a);
        b.changeIdentifier(IdentifierType.PHONE, UUID.randomUUID(), new byte[] {5, 9}, new byte[] {1}, 1, NOW);

        assertThatThrownBy(() -> accounts.save(b)).isInstanceOfSatisfying(DomainException.class,
                e -> assertThat(e.error()).isEqualTo(IdentityError.IDENTIFIER_EXISTS));
    }
}
