package vn.hsr.ticket.identity.credential.infrastructure.persistence;

import java.sql.Timestamp;
import java.util.Optional;
import java.util.UUID;
import org.springframework.jdbc.core.simple.JdbcClient;
import vn.hsr.ticket.identity.credential.domain.CredentialRepository;
import vn.hsr.ticket.identity.credential.domain.PasswordCredential;

public class JdbcCredentialRepository implements CredentialRepository {

    private final JdbcClient jdbc;

    public JdbcCredentialRepository(JdbcClient jdbc) {
        this.jdbc = jdbc;
    }

    @Override
    public Optional<PasswordCredential> findPassword(UUID userId) {
        return jdbc.sql("SELECT * FROM identity.credential_password WHERE user_id = :u").param("u", userId)
                .query((rs, n) -> new PasswordCredential(rs.getObject("user_id", UUID.class),
                        rs.getString("password_hash"), rs.getInt("params_version"),
                        rs.getBoolean("is_change_required"), rs.getTimestamp("changed_at").toInstant()))
                .optional();
    }

    @Override
    public void savePassword(PasswordCredential c) {
        jdbc.sql("""
                INSERT INTO identity.credential_password (user_id, password_hash, algo, params_version,
                    is_change_required, changed_at)
                VALUES (:u, :hash, 'ARGON2ID', :v, :req, :at)
                ON CONFLICT (user_id) DO UPDATE SET password_hash = EXCLUDED.password_hash,
                    params_version = EXCLUDED.params_version, is_change_required = EXCLUDED.is_change_required,
                    changed_at = EXCLUDED.changed_at
                """)
                .param("u", c.userId()).param("hash", c.hash()).param("v", c.paramsVersion())
                .param("req", c.changeRequired()).param("at", Timestamp.from(c.changedAt())).update();
    }

    @Override
    public void deletePassword(UUID userId) {
        jdbc.sql("DELETE FROM identity.credential_password WHERE user_id = :u").param("u", userId).update();
    }
}
