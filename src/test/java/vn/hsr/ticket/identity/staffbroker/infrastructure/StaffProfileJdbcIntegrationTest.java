package vn.hsr.ticket.identity.staffbroker.infrastructure;

import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.assertThatThrownBy;

import java.util.UUID;
import org.flywaydb.core.Flyway;
import org.junit.jupiter.api.BeforeAll;
import org.junit.jupiter.api.Test;
import org.springframework.jdbc.core.simple.JdbcClient;
import org.springframework.jdbc.datasource.DriverManagerDataSource;
import org.testcontainers.junit.jupiter.Container;
import org.testcontainers.junit.jupiter.Testcontainers;
import org.testcontainers.postgresql.PostgreSQLContainer;
import vn.hsr.ticket.identity.shared.kernel.DomainException;
import vn.hsr.ticket.identity.shared.kernel.IdentityError;
import vn.hsr.ticket.identity.staffbroker.domain.StaffProfile;
import vn.hsr.ticket.identity.staffbroker.infrastructure.persistence.JdbcStaffProfileRepository;
import vn.hsr.ticket.identity.staffbroker.infrastructure.persistence.JdbcStaffRefAdapter;
import vn.hsr.ticket.identity.support.Fakes;
import vn.hsr.ticket.identity.shared.port.StaffRefPort.StaffRef;
import java.util.List;

/** Tìm kiếm, phân trang và chỉ mục mã nhân viên duy nhất của {@code staff_profile} trên PG16 thật. */
@Testcontainers
class StaffProfileJdbcIntegrationTest {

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

    private UUID staff(JdbcStaffProfileRepository repo, String code, String search) {
        UUID id = UUID.randomUUID();
        jdbc.sql("INSERT INTO identity.user_account (id, tenant_id, status) VALUES (:u, :t, 'PENDING')")
                .param("u", id).param("t", staffTenant).update();
        repo.upsert(new StaffProfile(id, code, new byte[] {1}, search, 1, "OPS"));
        return id;
    }

    @Test
    void tim_theo_ten_chua_chuoi_hoac_dung_ma_va_phan_trang() {
        var repo = new JdbcStaffProfileRepository(jdbc);
        UUID an = staff(repo, "IT01", "nguyen van an");
        staff(repo, "IT02", "tran thi binh");
        UUID cuong = staff(repo, "IT03", "le van cuong");

        assertThat(repo.search("van", null, 0, 10)).extracting(StaffProfile::userId).containsExactly(cuong, an);
        assertThat(repo.count("van", null)).isEqualTo(2);
        assertThat(repo.search("khong-co", "IT02", 0, 10)).extracting(StaffProfile::employeeCode)
                .containsExactly("IT02");
        assertThat(repo.search("van", null, 1, 1)).extracting(StaffProfile::userId).containsExactly(an);
        assertThat(repo.findUserIdByEmployeeCode("IT03")).contains(cuong);
    }

    @Test
    void ky_tu_dai_dien_cua_like_trong_chuoi_tim_duoc_coi_la_ky_tu_thuong() {
        var repo = new JdbcStaffProfileRepository(jdbc);
        staff(repo, "LK01", "abc def");

        assertThat(repo.count("%", null)).isZero();
        assertThat(repo.count("_bc", null)).isZero();
        assertThat(repo.count("bc d", null)).isEqualTo(1);
    }

    @Test
    void ma_nhan_vien_trung_bao_ton_tai() {
        var repo = new JdbcStaffProfileRepository(jdbc);
        staff(repo, "DUP01", "x");

        assertThatThrownBy(() -> staff(repo, "DUP01", "y")).isInstanceOfSatisfying(DomainException.class,
                e -> assertThat(e.error()).isEqualTo(IdentityError.IDENTIFIER_EXISTS));
    }

    @Test
    void tra_theo_lo_bo_qua_id_khong_co_ho_so() {
        var repo = new JdbcStaffProfileRepository(jdbc);
        var cipher = new Fakes.HmacCipher();
        UUID a = UUID.randomUUID();
        UUID b = UUID.randomUUID();
        for (UUID id : List.of(a, b)) {
            jdbc.sql("INSERT INTO identity.user_account (id, tenant_id, status) VALUES (:u, :t, 'ACTIVE')")
                    .param("u", id).param("t", staffTenant).update();
        }
        repo.upsert(new StaffProfile(a, "REF01", cipher.encrypt("Nguyễn Văn A").ciphertext(), "ref alpha", 1, null));
        repo.upsert(new StaffProfile(b, "REF02", cipher.encrypt("Trần B").ciphertext(), "ref beta", 1, null));
        var refs = new JdbcStaffRefAdapter(jdbc, cipher);

        var found = refs.refs(List.of(a, b, UUID.randomUUID()));

        assertThat(found).hasSize(2);
        assertThat(found.get(a)).isEqualTo(new StaffRef(a, "REF01", "Nguyễn Văn A"));
        assertThat(found.get(b).displayName()).isEqualTo("Trần B");
        assertThat(found.get(a).toString()).doesNotContain("Nguyễn");
        assertThat(refs.refs(List.of())).isEmpty();
        assertThat(refs.ref(null)).isNull();
    }

    @Test
    void search_include_exclude() {
        var repo = new JdbcStaffProfileRepository(jdbc);
        UUID x = staff(repo, "INC01", "zzinc one");
        UUID y = staff(repo, "INC02", "zzinc two");
        staff(repo, "INC03", "zzinc three");

        assertThat(repo.search("zzinc", null, java.util.Set.of(x, y), null, 0, 10)).extracting(StaffProfile::userId)
                .containsExactly(x, y);
        assertThat(repo.count("zzinc", null, java.util.Set.of(x, y), java.util.Set.of(y))).isEqualTo(1);
        assertThat(repo.search("zzinc", null, null, java.util.Set.of(x), 0, 10)).extracting(StaffProfile::employeeCode)
                .containsExactly("INC03", "INC02");
        assertThat(repo.count("zzinc", null, null, null)).isEqualTo(3);
    }
}
