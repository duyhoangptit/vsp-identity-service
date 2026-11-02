package vn.hsr.ticket.identity.token.infrastructure.persistence;

import java.sql.ResultSet;
import java.sql.SQLException;
import java.sql.Timestamp;
import java.time.Instant;
import java.util.List;
import org.springframework.dao.DuplicateKeyException;
import org.springframework.jdbc.core.simple.JdbcClient;
import vn.hsr.ticket.identity.shared.kernel.DomainException;
import vn.hsr.ticket.identity.shared.kernel.IdentityError;
import vn.hsr.ticket.identity.token.domain.SigningKey;
import vn.hsr.ticket.identity.token.domain.SigningKeyRepository;

public class JdbcSigningKeyRepository implements SigningKeyRepository {

    private static final String PUBLISHED = "SELECT tenant_id, kid, public_key_pem, private_key_ref, status, publish_at, "
            + "sign_from_at, sign_until_at, retire_at FROM identity.signing_key "
            + "WHERE tenant_id = :tenantId AND status <> 'RETIRED' ORDER BY id";

    private final JdbcClient jdbc;

    public JdbcSigningKeyRepository(JdbcClient jdbc) {
        this.jdbc = jdbc;
    }

    @Override
    public List<SigningKey> findPublished(int tenantId) {
        return jdbc.sql(PUBLISHED).param("tenantId", tenantId).query((rs, n) -> map(rs)).list();
    }

    @Override
    public List<SigningKey> lockPublished(int tenantId) {
        return jdbc.sql(PUBLISHED + " FOR UPDATE").param("tenantId", tenantId).query((rs, n) -> map(rs)).list();
    }

    @Override
    public void insert(SigningKey key) {
        try {
            jdbc.sql("INSERT INTO identity.signing_key (tenant_id, kid, alg, public_key_pem, private_key_ref, status, "
                            + "publish_at, sign_from_at, sign_until_at, retire_at) VALUES (:tenantId, :kid, 'ES256', "
                            + ":pem, :ref, :status, :publishAt, :signFromAt, :signUntilAt, :retireAt)")
                    .param("tenantId", key.tenantId())
                    .param("kid", key.kid())
                    .param("pem", key.publicKeyPem())
                    .param("ref", key.privateKeyRef())
                    .param("status", key.status().name())
                    .param("publishAt", ts(key.publishAt()))
                    .param("signFromAt", ts(key.signFromAt()))
                    .param("signUntilAt", ts(key.signUntilAt()))
                    .param("retireAt", ts(key.retireAt()))
                    .update();
        } catch (DuplicateKeyException e) {
            // Pod khác vừa tạo khoá PENDING cho realm, hoặc trùng kid.
            throw new DomainException(IdentityError.VERSION_CONFLICT);
        }
    }

    @Override
    public void update(SigningKey key) {
        jdbc.sql("UPDATE identity.signing_key SET status = :status, sign_from_at = :signFromAt, "
                        + "sign_until_at = :signUntilAt, retire_at = :retireAt WHERE tenant_id = :tenantId AND kid = :kid")
                .param("status", key.status().name())
                .param("signFromAt", ts(key.signFromAt()))
                .param("signUntilAt", ts(key.signUntilAt()))
                .param("retireAt", ts(key.retireAt()))
                .param("tenantId", key.tenantId())
                .param("kid", key.kid())
                .update();
    }

    private static Timestamp ts(Instant at) {
        return at == null ? null : Timestamp.from(at);
    }

    private static Instant instant(ResultSet rs, String column) throws SQLException {
        Timestamp value = rs.getTimestamp(column);
        return value == null ? null : value.toInstant();
    }

    private static SigningKey map(ResultSet rs) throws SQLException {
        return new SigningKey(rs.getInt("tenant_id"), rs.getString("kid"), rs.getString("public_key_pem"),
                rs.getString("private_key_ref"), SigningKey.Status.valueOf(rs.getString("status")),
                instant(rs, "publish_at"), instant(rs, "sign_from_at"), instant(rs, "sign_until_at"),
                instant(rs, "retire_at"));
    }
}
