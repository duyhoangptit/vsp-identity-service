package vn.hsr.ticket.identity.account.infrastructure.persistence;

import static org.assertj.core.api.Assertions.assertThat;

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
import tools.jackson.databind.json.JsonMapper;
import vn.hsr.ticket.identity.account.domain.AccountStatus;
import vn.hsr.ticket.identity.account.domain.IdentifierType;
import vn.hsr.ticket.identity.account.domain.UserAccount;
import vn.hsr.ticket.identity.account.domain.UserIdentifier;
import vn.hsr.ticket.identity.credential.domain.PasswordCredential;
import vn.hsr.ticket.identity.credential.infrastructure.persistence.JdbcCredentialRepository;
import vn.hsr.ticket.identity.federation.infrastructure.persistence.JdbcFederationRepository;

/**
 * Chạy toàn bộ migration trên PostgreSQL 16 sạch rồi xoá dữ liệu bằng các adapter JDBC thật: ẩn danh định danh
 * được ghi xuống DB, xoá mật khẩu và liên kết IdP, lý do thu hồi {@code ACCOUNT_DELETED} qua CHECK. Cần Docker.
 */
@Testcontainers
class AccountErasureJdbcIntegrationTest {

    @Container
    static final PostgreSQLContainer PG = new PostgreSQLContainer("postgres:16-alpine");

    private static JdbcClient jdbc;
    private static int customerTenant;

    @BeforeAll
    static void migrate() {
        var dataSource = new DriverManagerDataSource(PG.getJdbcUrl(), PG.getUsername(), PG.getPassword());
        Flyway.configure().dataSource(dataSource)
                .locations("filesystem:src/main/resources/db/migration/platform",
                        "filesystem:src/main/resources/db/migration/identity")
                .schemas("identity").table("flyway_schema_history_identity")
                .load().migrate();
        jdbc = JdbcClient.create(dataSource);
        customerTenant = jdbc.sql("SELECT id FROM identity.tenant WHERE tenant_code = 'ticket-customer'")
                .query(Integer.class).single();
    }

    @Test
    void an_danh_hoa_ghi_xuong_db_va_xoa_credential_lien_ket_idp() {
        var accounts = new JdbcUserAccountRepository(jdbc);
        var credentials = new JdbcCredentialRepository(jdbc);
        var federation = new JdbcFederationRepository(jdbc, JsonMapper.builder().build());
        Instant now = Instant.parse("2026-10-23T00:00:00Z");
        UUID userId = UUID.randomUUID();
        var phone = UserIdentifier.verified(UUID.randomUUID(), IdentifierType.PHONE, new byte[] {1, 2, 3},
                new byte[] {4, 5, 6}, 1, true, now);
        accounts.save(UserAccount.registerWithVerifiedPhone(userId, customerTenant, phone, now));
        credentials.savePassword(new PasswordCredential(userId, "hash", 1, false, now));
        federation.link(customerTenant, userId, "GOOGLE", "https://accounts.google.com", "sub-1");

        UserAccount account = accounts.findById(userId).orElseThrow();
        account.anonymize(now);
        accounts.save(account);
        credentials.deletePassword(userId);
        federation.unlinkAll(userId);

        Map<String, Object> identifier = jdbc.sql(
                "SELECT value_hash, value_enc, deleted_at FROM identity.user_identifier WHERE user_id = :u")
                .param("u", userId).query().singleRow();
        assertThat(identifier.get("value_hash")).isNull();
        assertThat(identifier.get("value_enc")).isNull();
        assertThat(identifier.get("deleted_at")).isNotNull();
        assertThat(accounts.findById(userId).orElseThrow().status()).isEqualTo(AccountStatus.DELETED);
        assertThat(accounts.findByIdentifier(customerTenant, IdentifierType.PHONE, new byte[] {1, 2, 3})).isEmpty();
        assertThat(credentials.findPassword(userId)).isEmpty();
        assertThat(jdbc.sql("SELECT count(*) FROM identity.federated_identity WHERE user_id = :u").param("u", userId)
                .query(Integer.class).single()).isZero();
        // Dòng user_account vẫn còn (giữ khoá cho audit).
        assertThat(jdbc.sql("SELECT count(*) FROM identity.user_account WHERE id = :u").param("u", userId)
                .query(Integer.class).single()).isOne();
    }

    @Test
    void gen_uuid_v7_chay_duoc_voi_db_user_khong_ten_identity() {
        // DB user của container là "test": bản cũ (pgcrypto không kèm schema) lỗi ở đây.
        UUID first = jdbc.sql("SELECT platform.gen_uuid_v7()").query(UUID.class).single();
        UUID second = jdbc.sql("SELECT platform.gen_uuid_v7()").query(UUID.class).single();

        assertThat(first.version()).isEqualTo(7);
        assertThat(first.variant()).isEqualTo(2);
        assertThat(first).isNotEqualTo(second);
    }

    @Test
    void check_revoke_reason_nhan_account_deleted() {
        UUID userId = UUID.randomUUID();
        jdbc.sql("INSERT INTO identity.user_account (id, tenant_id, status) VALUES (:u, :t, 'ACTIVE')")
                .param("u", userId).param("t", customerTenant).update();
        UUID sid = UUID.randomUUID();
        jdbc.sql("""
                INSERT INTO identity.auth_session (id, tenant_id, user_id, channel_code, auth_methods, auth_level, expires_at)
                VALUES (:s, :t, :u, 'APP', '{otp}', 1, now() + interval '1 day')
                """).param("s", sid).param("t", customerTenant).param("u", userId).update();

        int updated = jdbc.sql("UPDATE identity.auth_session SET revoked_at = now(), revoke_reason = 'ACCOUNT_DELETED' "
                + "WHERE id = :s").param("s", sid).update();

        assertThat(updated).isOne();
    }
}
