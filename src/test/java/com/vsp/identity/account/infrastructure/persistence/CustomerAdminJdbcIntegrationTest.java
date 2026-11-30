package com.vsp.identity.account.infrastructure.persistence;

import static org.assertj.core.api.Assertions.assertThat;

import java.time.Instant;
import java.util.List;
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
import com.vsp.identity.account.domain.AccountStatus;
import com.vsp.identity.account.domain.IdentifierType;
import com.vsp.identity.account.domain.UserAccount;
import com.vsp.identity.account.domain.UserIdentifier;
import com.vsp.identity.federation.infrastructure.persistence.JdbcFederationRepository;

/** Truy vấn phục vụ {@code /internal/v1/customers} trên PostgreSQL 16 thật: trạng thái theo lô, provider đã liên kết. */
@Testcontainers
class CustomerAdminJdbcIntegrationTest {

    @Container
    static final PostgreSQLContainer PG = new PostgreSQLContainer("postgres:16-alpine");

    private static JdbcClient jdbc;
    private static int customerTenant;
    private static int staffTenant;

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
        staffTenant = jdbc.sql("SELECT id FROM identity.tenant WHERE tenant_code = 'ticket-staff'")
                .query(Integer.class).single();
    }

    private static UUID customer(JdbcUserAccountRepository accounts, byte hashSeed, Instant now) {
        UUID id = UUID.randomUUID();
        var phone = UserIdentifier.verified(UUID.randomUUID(), IdentifierType.PHONE, new byte[] {hashSeed, 7, 7},
                new byte[] {1}, 1, true, now);
        accounts.save(UserAccount.registerWithVerifiedPhone(id, customerTenant, phone, now));
        return id;
    }

    @Test
    void trang_thai_theo_lo_chi_lay_realm_khach() {
        var accounts = new JdbcUserAccountRepository(jdbc);
        Instant now = Instant.parse("2026-11-30T00:00:00Z");
        UUID active = customer(accounts, (byte) 1, now);
        UUID disabled = customer(accounts, (byte) 2, now);
        UserAccount d = accounts.findById(disabled).orElseThrow();
        d.disable("FRAUD");
        accounts.save(d);
        UUID staff = accounts.save(UserAccount.provisionStaff(UUID.randomUUID(), staffTenant, now)).id();

        Map<UUID, AccountStatus> rows = accounts.findStatuses(customerTenant,
                List.of(active, disabled, staff, UUID.randomUUID()));

        assertThat(rows).containsOnly(Map.entry(active, AccountStatus.ACTIVE),
                Map.entry(disabled, AccountStatus.DISABLED));
        assertThat(accounts.findStatuses(customerTenant, List.of())).isEmpty();
    }

    @Test
    void provider_da_lien_ket_khong_trung_va_sap_xep() {
        var accounts = new JdbcUserAccountRepository(jdbc);
        var federation = new JdbcFederationRepository(jdbc, JsonMapper.builder().build());
        UUID userId = customer(accounts, (byte) 3, Instant.parse("2026-11-30T00:00:00Z"));
        federation.link(customerTenant, userId, "GOOGLE", "https://accounts.google.com", "sub-1");
        federation.link(customerTenant, userId, "APPLE", "https://appleid.apple.com", "sub-2");

        assertThat(federation.providersOf(userId)).containsExactly("APPLE", "GOOGLE");
        assertThat(federation.providersOf(UUID.randomUUID())).isEmpty();
    }
}
