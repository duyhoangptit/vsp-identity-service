package vn.hsr.ticket.identity.device.infrastructure.persistence;

import java.sql.ResultSet;
import java.sql.SQLException;
import java.sql.Timestamp;
import java.time.Instant;
import java.util.Base64;
import java.util.List;
import java.util.Optional;
import java.util.UUID;
import org.springframework.dao.DuplicateKeyException;
import org.springframework.jdbc.core.simple.JdbcClient;
import vn.hsr.ticket.identity.device.api.DevicePlatform;
import vn.hsr.ticket.identity.device.domain.DeviceKey;
import vn.hsr.ticket.identity.device.domain.DeviceRepository;
import vn.hsr.ticket.identity.device.domain.UserDevice;
import vn.hsr.ticket.identity.shared.kernel.DomainException;
import vn.hsr.ticket.identity.shared.kernel.IdentityError;

/**
 * {@code user_device} và {@code credential_key}. {@code credentialId} ở domain là base64url, DB lưu bytea.
 * Khoá {@code DEVICE_KEY} ACTIVE duy nhất theo thiết bị do chỉ mục {@code uq_credential_key_user_device_id_active}
 * bảo vệ: use case phải lưu khoá cũ ở trạng thái REVOKED trước khi thêm khoá mới. Hai lượt gắn song song đụng chỉ mục
 * duy nhất thì trả {@code IDN-4091} thay vì 500.
 */
public class JdbcDeviceRepository implements DeviceRepository {

    private static final Base64.Encoder B64 = Base64.getUrlEncoder().withoutPadding();

    private final JdbcClient jdbc;

    public JdbcDeviceRepository(JdbcClient jdbc) {
        this.jdbc = jdbc;
    }

    @Override
    public Optional<UserDevice> findDevice(UUID deviceId) {
        return jdbc.sql("SELECT * FROM identity.user_device WHERE id = :id").param("id", deviceId)
                .query((rs, n) -> mapDevice(rs)).optional();
    }

    @Override
    public Optional<UserDevice> findDeviceByHash(UUID userId, byte[] deviceHash) {
        return jdbc.sql("SELECT * FROM identity.user_device WHERE user_id = :user AND device_hash = :hash")
                .param("user", userId).param("hash", deviceHash).query((rs, n) -> mapDevice(rs)).optional();
    }

    @Override
    public List<UserDevice> findActiveDevices(UUID userId) {
        return jdbc.sql("SELECT * FROM identity.user_device WHERE user_id = :user AND status = 'ACTIVE' "
                + "ORDER BY first_seen_at, id").param("user", userId).query((rs, n) -> mapDevice(rs)).list();
    }

    @Override
    public void saveDevice(UserDevice d) {
        try {
            upsertDevice(d);
        } catch (DuplicateKeyException e) {
            throw new DomainException(IdentityError.IDENTIFIER_EXISTS, "Thiết bị đang được gắn khoá ở yêu cầu khác");
        }
    }

    private void upsertDevice(UserDevice d) {
        jdbc.sql("""
                INSERT INTO identity.user_device (id, tenant_id, user_id, platform_code, device_hash, device_name,
                                                  status, first_seen_at, last_seen_at)
                VALUES (:id, :tenant, :user, :platform, :hash, :name, :status, :firstSeen, :lastSeen)
                ON CONFLICT (id) DO UPDATE SET
                    platform_code = EXCLUDED.platform_code,
                    device_name = EXCLUDED.device_name,
                    status = EXCLUDED.status,
                    last_seen_at = EXCLUDED.last_seen_at
                """)
                .param("id", d.id()).param("tenant", d.tenantId()).param("user", d.userId())
                .param("platform", d.platform().name()).param("hash", d.deviceHash())
                .param("name", d.deviceName()).param("status", d.status().name())
                .param("firstSeen", Timestamp.from(d.firstSeenAt())).param("lastSeen", Timestamp.from(d.lastSeenAt()))
                .update();
    }

    @Override
    public List<DeviceKey> findActiveKeys(UUID userId) {
        return jdbc.sql("SELECT * FROM identity.credential_key WHERE user_id = :user AND status = 'ACTIVE' "
                + "AND key_kind = 'DEVICE_KEY' ORDER BY created_at, id")
                .param("user", userId).query((rs, n) -> mapKey(rs)).list();
    }

    @Override
    public Optional<DeviceKey> findKeyByCredentialId(String credentialId) {
        byte[] raw;
        try {
            raw = Base64.getUrlDecoder().decode(credentialId);
        } catch (IllegalArgumentException e) {
            return Optional.empty();
        }
        return jdbc.sql("SELECT * FROM identity.credential_key WHERE credential_id = :cred AND key_kind = 'DEVICE_KEY'")
                .param("cred", raw).query((rs, n) -> mapKey(rs)).optional();
    }

    @Override
    public void saveKey(DeviceKey k) {
        try {
            upsertKey(k);
        } catch (DuplicateKeyException e) {
            throw new DomainException(IdentityError.IDENTIFIER_EXISTS, "Thiết bị đang được gắn khoá ở yêu cầu khác");
        }
    }

    private void upsertKey(DeviceKey k) {
        jdbc.sql("""
                INSERT INTO identity.credential_key (id, tenant_id, user_id, user_device_id, key_kind, credential_id,
                                                     public_key, cose_alg, status, created_at, last_used_at)
                VALUES (:id, :tenant, :user, :device, :kind, :cred, :pub, :alg, :status, :createdAt, :lastUsed)
                ON CONFLICT (id) DO UPDATE SET
                    status = EXCLUDED.status,
                    last_used_at = EXCLUDED.last_used_at
                """)
                .param("id", k.id()).param("tenant", k.tenantId()).param("user", k.userId())
                .param("device", k.userDeviceId()).param("kind", k.kind().name())
                .param("cred", Base64.getUrlDecoder().decode(k.credentialId())).param("pub", k.publicKey())
                .param("alg", k.coseAlg()).param("status", k.status().name())
                .param("createdAt", Timestamp.from(k.createdAt()))
                .param("lastUsed", k.lastUsedAt() == null ? null : Timestamp.from(k.lastUsedAt())).update();
    }

    @Override
    public boolean touchKey(UUID keyId, Instant at) {
        return jdbc.sql("""
                UPDATE identity.credential_key SET last_used_at = GREATEST(COALESCE(last_used_at, :at), :at)
                WHERE id = :id AND status = 'ACTIVE'
                """).param("id", keyId).param("at", Timestamp.from(at)).update() == 1;
    }

    @Override
    public boolean touchDevice(UUID deviceId, Instant at) {
        return jdbc.sql("""
                UPDATE identity.user_device SET last_seen_at = GREATEST(COALESCE(last_seen_at, :at), :at)
                WHERE id = :id AND status = 'ACTIVE'
                """).param("id", deviceId).param("at", Timestamp.from(at)).update() == 1;
    }

    @Override
    public void deleteAll(UUID userId) {
        // credential_key trỏ tới user_device bằng FK RESTRICT: xoá khoá trước.
        jdbc.sql("DELETE FROM identity.credential_key WHERE user_id = :user").param("user", userId).update();
        jdbc.sql("DELETE FROM identity.user_device WHERE user_id = :user").param("user", userId).update();
    }

    private static UserDevice mapDevice(ResultSet rs) throws SQLException {
        return new UserDevice(rs.getObject("id", UUID.class), rs.getInt("tenant_id"),
                rs.getObject("user_id", UUID.class), DevicePlatform.valueOf(rs.getString("platform_code")),
                rs.getBytes("device_hash"), rs.getString("device_name"),
                UserDevice.Status.valueOf(rs.getString("status")), instant(rs, "first_seen_at"),
                instant(rs, "last_seen_at"));
    }

    private static DeviceKey mapKey(ResultSet rs) throws SQLException {
        return new DeviceKey(rs.getObject("id", UUID.class), rs.getInt("tenant_id"),
                rs.getObject("user_id", UUID.class), rs.getObject("user_device_id", UUID.class),
                DeviceKey.Kind.valueOf(rs.getString("key_kind")), B64.encodeToString(rs.getBytes("credential_id")),
                rs.getBytes("public_key"), rs.getInt("cose_alg"), DeviceKey.Status.valueOf(rs.getString("status")),
                instant(rs, "created_at"), instant(rs, "last_used_at"));
    }

    private static Instant instant(ResultSet rs, String column) throws SQLException {
        Timestamp t = rs.getTimestamp(column);
        return t == null ? null : t.toInstant();
    }
}
