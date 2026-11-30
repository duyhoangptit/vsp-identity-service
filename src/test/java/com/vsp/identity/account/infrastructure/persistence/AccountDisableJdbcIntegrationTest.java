package com.vsp.identity.account.infrastructure.persistence;

import static org.assertj.core.api.Assertions.assertThat;

import java.time.Instant;
import java.util.UUID;
import org.flywaydb.core.Flyway;
import org.junit.jupiter.api.BeforeAll;
import org.junit.jupiter.api.Test;
import org.springframework.jdbc.core.simple.JdbcClient;
import org.springframework.jdbc.datasource.DriverManagerDataSource;
import org.testcontainers.junit.jupiter.Container;
import org.testcontainers.junit.jupiter.Testcontainers;
import org.testcontainers.postgresql.PostgreSQLContainer;
import com.vsp.identity.account.domain.UserAccount;

/** Cột {@code disabled_note} (ghi chú khi khoá nhân viên) trên PostgreSQL 16 thật. */
@Testcontainers
class AccountDisableJdbcIntegrationTest {

    @Container
    static final PostgreSQLContainer PG = new PostgreSQLContainer("postgres:16-alpine");

    private static JdbcClient jdbc;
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
        staffTenant = jdbc.sql("SELECT id FROM identity.tenant WHERE tenant_code = 'ticket-staff'")
                .query(Integer.class).single();
    }

    @Test
    void ghi_chu_luu_va_xoa() {
        var accounts = new JdbcUserAccountRepository(jdbc);
        UUID id = accounts.save(UserAccount.registerFederated(UUID.randomUUID(), staffTenant,
                Instant.parse("2026-11-30T00:00:00Z"))).id();

        UserAccount a = accounts.findById(id).orElseThrow();
        a.disable("OTHER", "Chuyển công ty con");
        accounts.save(a);
        UserAccount disabled = accounts.findById(id).orElseThrow();
        assertThat(disabled.disabledReason()).isEqualTo("OTHER");
        assertThat(disabled.disabledNote()).isEqualTo("Chuyển công ty con");

        disabled.enable();
        accounts.save(disabled);
        UserAccount enabled = accounts.findById(id).orElseThrow();
        assertThat(enabled.disabledReason()).isNull();
        assertThat(enabled.disabledNote()).isNull();
    }
}
