package vn.hsr.ticket.identity.staffbroker.infrastructure.persistence;

import java.util.Collection;
import java.util.HashMap;
import java.util.LinkedHashSet;
import java.util.Map;
import java.util.UUID;
import org.springframework.jdbc.core.simple.JdbcClient;
import vn.hsr.ticket.identity.shared.port.PiiCipherPort;
import vn.hsr.ticket.identity.shared.port.StaffRefPort;

/** Một truy vấn {@code ANY} trên {@code staff_profile} rồi giải mã tên. */
public class JdbcStaffRefAdapter implements StaffRefPort {

    private final JdbcClient jdbc;
    private final PiiCipherPort cipher;

    public JdbcStaffRefAdapter(JdbcClient jdbc, PiiCipherPort cipher) {
        this.jdbc = jdbc;
        this.cipher = cipher;
    }

    @Override
    public Map<UUID, StaffRef> refs(Collection<UUID> userIds) {
        var ids = new LinkedHashSet<UUID>();
        userIds.stream().filter(java.util.Objects::nonNull).forEach(ids::add);
        if (ids.isEmpty()) {
            return Map.of();
        }
        Map<UUID, StaffRef> result = new HashMap<>();
        jdbc.sql("""
                SELECT user_id, employee_code, display_name_enc, enc_key_version FROM identity.staff_profile
                WHERE user_id = ANY(:ids)""").param("ids", ids.toArray(UUID[]::new))
                .query((rs, n) -> {
                    UUID id = rs.getObject("user_id", UUID.class);
                    return new StaffRef(id, rs.getString("employee_code"),
                            cipher.decrypt(rs.getBytes("display_name_enc"), rs.getInt("enc_key_version")));
                }).list().forEach(ref -> result.put(ref.userId(), ref));
        return result;
    }
}
