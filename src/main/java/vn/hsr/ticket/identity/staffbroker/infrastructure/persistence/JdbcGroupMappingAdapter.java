package vn.hsr.ticket.identity.staffbroker.infrastructure.persistence;

import org.springframework.jdbc.core.simple.JdbcClient;
import vn.hsr.ticket.identity.shared.port.GroupMappingPort;

/** {@code staff_group_role_mapping} còn dòng nào trỏ tới vai trò không. */
public class JdbcGroupMappingAdapter implements GroupMappingPort {

    private final JdbcClient jdbc;

    public JdbcGroupMappingAdapter(JdbcClient jdbc) {
        this.jdbc = jdbc;
    }

    @Override
    public boolean isMapped(int roleId) {
        return jdbc.sql("SELECT EXISTS (SELECT 1 FROM identity.staff_group_role_mapping WHERE role_id = :r)")
                .param("r", roleId).query(Boolean.class).single();
    }
}
