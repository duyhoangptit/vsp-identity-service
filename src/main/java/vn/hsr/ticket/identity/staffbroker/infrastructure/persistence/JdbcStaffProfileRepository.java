package vn.hsr.ticket.identity.staffbroker.infrastructure.persistence;

import java.sql.ResultSet;
import java.sql.SQLException;
import java.util.List;
import java.util.Optional;
import java.util.UUID;
import org.springframework.dao.DuplicateKeyException;
import org.springframework.jdbc.core.simple.JdbcClient;
import vn.hsr.ticket.identity.shared.kernel.DomainException;
import vn.hsr.ticket.identity.shared.kernel.IdentityError;
import vn.hsr.ticket.identity.staffbroker.domain.StaffProfile;
import vn.hsr.ticket.identity.staffbroker.domain.StaffProfileRepository;

public class JdbcStaffProfileRepository implements StaffProfileRepository {

    /** Bảng nhân viên nhỏ (hàng nghìn dòng) nên tìm "chứa" quét tuần tự là chấp nhận được. */
    private static final String MATCH = """
            (CAST(:text AS varchar) IS NULL AND CAST(:code AS varchar) IS NULL)
            OR (CAST(:text AS varchar) IS NOT NULL AND display_name_search LIKE '%' || :text || '%' ESCAPE '\\')
            OR (CAST(:code AS varchar) IS NOT NULL AND employee_code = :code)
            """;

    private final JdbcClient jdbc;

    public JdbcStaffProfileRepository(JdbcClient jdbc) {
        this.jdbc = jdbc;
    }

    @Override
    public void upsert(StaffProfile p) {
        try {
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
        } catch (DuplicateKeyException e) {
            if (e.getMessage() != null && e.getMessage().contains("uq_staff_profile_employee_code")) {
                throw new DomainException(IdentityError.IDENTIFIER_EXISTS, "Mã nhân viên đã tồn tại");
            }
            throw e;
        }
    }

    @Override
    public Optional<UUID> findUserIdByEmployeeCode(String employeeCode) {
        return jdbc.sql("SELECT user_id FROM identity.staff_profile WHERE employee_code = :code")
                .param("code", employeeCode).query(UUID.class).optional();
    }

    @Override
    public Optional<StaffProfile> findByUserId(UUID userId) {
        return jdbc.sql("SELECT * FROM identity.staff_profile WHERE user_id = :u").param("u", userId)
                .query((rs, n) -> map(rs)).optional();
    }

    @Override
    public List<StaffProfile> search(String text, String code, java.util.Set<UUID> include,
                                     java.util.Set<UUID> exclude, int offset, int limit) {
        if (include != null && include.isEmpty()) {
            return List.of();
        }
        return jdbc.sql("SELECT * FROM identity.staff_profile WHERE (" + MATCH + ")" + IDS
                        + " ORDER BY display_name_search, user_id LIMIT :limit OFFSET :offset")
                .param("text", escape(text)).param("code", code).param("inc", ids(include)).param("exc", ids(exclude))
                .param("limit", limit).param("offset", offset).query((rs, n) -> map(rs)).list();
    }

    @Override
    public long count(String text, String code, java.util.Set<UUID> include, java.util.Set<UUID> exclude) {
        if (include != null && include.isEmpty()) {
            return 0;
        }
        return jdbc.sql("SELECT count(*) FROM identity.staff_profile WHERE (" + MATCH + ")" + IDS)
                .param("text", escape(text)).param("code", code).param("inc", ids(include)).param("exc", ids(exclude))
                .query(Long.class).single();
    }

    /** Tập id lọc thêm (từ api của module khác): null là không lọc. */
    private static final String IDS = """
             AND (CAST(:inc AS uuid[]) IS NULL OR user_id = ANY(CAST(:inc AS uuid[])))
             AND (CAST(:exc AS uuid[]) IS NULL OR NOT (user_id = ANY(CAST(:exc AS uuid[]))))""";

    private static UUID[] ids(java.util.Set<UUID> ids) {
        return ids == null ? null : ids.toArray(UUID[]::new);
    }

    /** Ký tự đại diện của LIKE trong chuỗi tìm được coi là ký tự thường. */
    private static String escape(String text) {
        return text == null ? null : text.replace("\\", "\\\\").replace("%", "\\%").replace("_", "\\_");
    }

    private static StaffProfile map(ResultSet rs) throws SQLException {
        return new StaffProfile(rs.getObject("user_id", UUID.class), rs.getString("employee_code"),
                rs.getBytes("display_name_enc"), rs.getString("display_name_search"), rs.getInt("enc_key_version"),
                rs.getString("department_code"));
    }
}
