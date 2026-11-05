package vn.hsr.ticket.identity.rbac.infrastructure.persistence;

import java.sql.ResultSet;
import java.sql.SQLException;
import java.util.List;
import java.util.Optional;
import org.springframework.jdbc.core.simple.JdbcClient;
import vn.hsr.ticket.identity.rbac.domain.Application;
import vn.hsr.ticket.identity.rbac.domain.ApplicationRepository;

public class JdbcApplicationRepository implements ApplicationRepository {

    private static final String SELECT = "SELECT id, app_code, name_vi, status FROM identity.application";

    private final JdbcClient jdbc;

    public JdbcApplicationRepository(JdbcClient jdbc) {
        this.jdbc = jdbc;
    }

    @Override
    public Optional<Application> findByCode(String code) {
        return jdbc.sql(SELECT + " WHERE app_code = :c").param("c", code).query((rs, n) -> map(rs)).optional();
    }

    @Override
    public List<Application> findAll() {
        return jdbc.sql(SELECT + " ORDER BY app_code").query((rs, n) -> map(rs)).list();
    }

    private Application map(ResultSet rs) throws SQLException {
        return new Application(rs.getInt("id"), rs.getString("app_code"), rs.getString("name_vi"),
                "ACTIVE".equals(rs.getString("status")));
    }
}
