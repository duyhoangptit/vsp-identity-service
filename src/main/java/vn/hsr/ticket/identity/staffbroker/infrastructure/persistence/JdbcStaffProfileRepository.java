package vn.hsr.ticket.identity.staffbroker.infrastructure.persistence;

import org.springframework.jdbc.core.simple.JdbcClient;
import vn.hsr.ticket.identity.staffbroker.domain.StaffProfile;
import vn.hsr.ticket.identity.staffbroker.domain.StaffProfileRepository;

public class JdbcStaffProfileRepository implements StaffProfileRepository {

    private final JdbcClient jdbc;

    public JdbcStaffProfileRepository(JdbcClient jdbc) {
        this.jdbc = jdbc;
    }

    @Override
    public void upsert(StaffProfile p) {
        jdbc.sql("""
                INSERT INTO identity.staff_profile (user_id, employee_code, display_name_enc, display_name_search,
                    enc_key_version, department_code, synced_at)
                VALUES (:u, :code, :enc, :search, :ver, :dept, now())
                ON CONFLICT (user_id) DO UPDATE SET employee_code = EXCLUDED.employee_code,
                    display_name_enc = EXCLUDED.display_name_enc, display_name_search = EXCLUDED.display_name_search,
                    enc_key_version = EXCLUDED.enc_key_version, department_code = EXCLUDED.department_code,
                    synced_at = now()
                """).param("u", p.userId()).param("code", p.employeeCode()).param("enc", p.displayNameEnc())
                .param("search", p.displayNameSearch()).param("ver", p.encKeyVersion())
                .param("dept", p.departmentCode()).update();
    }
}
