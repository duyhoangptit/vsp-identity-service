package vn.hsr.ticket.identity.device.infrastructure;

import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.assertThatThrownBy;

import java.time.Instant;
import java.util.Base64;
import java.util.List;
import java.util.UUID;
import org.flywaydb.core.Flyway;
import org.junit.jupiter.api.BeforeAll;
import org.junit.jupiter.api.Test;
import org.springframework.dao.DataIntegrityViolationException;
import org.springframework.jdbc.core.simple.JdbcClient;
import org.springframework.jdbc.datasource.DriverManagerDataSource;
import org.testcontainers.junit.jupiter.Container;
import org.testcontainers.junit.jupiter.Testcontainers;
import org.testcontainers.postgresql.PostgreSQLContainer;
import vn.hsr.ticket.identity.device.api.DevicePlatform;
import vn.hsr.ticket.identity.device.domain.DeviceKey;
import vn.hsr.ticket.identity.device.domain.UserDevice;
import vn.hsr.ticket.identity.device.infrastructure.persistence.JdbcDeviceRepository;
import vn.hsr.ticket.identity.session.domain.AuthSession;
import vn.hsr.ticket.identity.session.infrastructure.persistence.JdbcSessionRepository;
import vn.hsr.ticket.identity.shared.kernel.DomainException;
import vn.hsr.ticket.identity.shared.kernel.IdentityError;

/** {@code user_device} và {@code credential_key} trên PG16 thật, kể cả chỉ mục một khoá ACTIVE mỗi thiết bị. */
@Testcontainers
class DeviceJdbcIntegrationTest {

    @Container
    static final PostgreSQLContainer PG = new PostgreSQLContainer("postgres:16-alpine");

    private static JdbcClient jdbc;
    private static JdbcDeviceRepository repo;
    private static int tenant;
    private static final Instant T0 = Instant.parse("2026-10-29T08:00:00Z");

    @BeforeAll
    static void migrate() {
        var dataSource = new DriverManagerDataSource(PG.getJdbcUrl(), PG.getUsername(), PG.getPassword());
        Flyway.configure().dataSource(dataSource)
                .locations("filesystem:src/main/resources/db/migration/platform",
                        "filesystem:src/main/resources/db/migration/identity")
                .schemas("identity").table("flyway_schema_history_identity")
                .load().migrate();
        jdbc = JdbcClient.create(dataSource);
        repo = new JdbcDeviceRepository(jdbc);
        tenant = jdbc.sql("SELECT id FROM identity.tenant WHERE tenant_code = 'ticket-customer'")
                .query(Integer.class).single();
    }

    private UUID user() {
        UUID id = UUID.randomUUID();
        jdbc.sql("INSERT INTO identity.user_account (id, tenant_id, status) VALUES (:u, :t, 'ACTIVE')")
                .param("u", id).param("t", tenant).update();
        return id;
    }

    private UserDevice device(UUID userId, byte seed) {
        var d = new UserDevice(UUID.randomUUID(), tenant, userId, DevicePlatform.IOS, new byte[] {seed, 2, 3},
                "iPhone", UserDevice.Status.ACTIVE, T0, T0);
        repo.saveDevice(d);
        return d;
    }

    private DeviceKey key(UserDevice d, String credentialId) {
        var k = new DeviceKey(UUID.randomUUID(), tenant, d.userId(), d.id(), DeviceKey.Kind.DEVICE_KEY, credentialId,
                new byte[] {9, 8, 7}, DeviceKey.COSE_ES256, DeviceKey.Status.ACTIVE, T0, null);
        repo.saveKey(k);
        return k;
    }

    private static String credentialId() {
        byte[] b = new byte[16];
        new java.security.SecureRandom().nextBytes(b);
        return Base64.getUrlEncoder().withoutPadding().encodeToString(b);
    }

    @Test
    void luu_va_doc_thiet_bi_va_khoa() {
        UUID userId = user();
        UserDevice d = device(userId, (byte) 1);
        DeviceKey k = key(d, credentialId());

        UserDevice found = repo.findDeviceByHash(userId, d.deviceHash()).orElseThrow();
        assertThat(found.id()).isEqualTo(d.id());
        assertThat(found.platform()).isEqualTo(DevicePlatform.IOS);
        assertThat(found.deviceName()).isEqualTo("iPhone");
        assertThat(found.firstSeenAt()).isEqualTo(T0);
        assertThat(repo.findDevice(d.id())).isPresent();
        assertThat(repo.findActiveDevices(userId)).extracting(UserDevice::id).containsExactly(d.id());

        DeviceKey byCred = repo.findKeyByCredentialId(k.credentialId()).orElseThrow();
        assertThat(byCred.id()).isEqualTo(k.id());
        assertThat(byCred.publicKey()).containsExactly(9, 8, 7);
        assertThat(byCred.coseAlg()).isEqualTo(-7);
        assertThat(byCred.lastUsedAt()).isNull();
        assertThat(repo.findKeyByCredentialId("khong-ton-tai")).isEmpty();
        assertThat(repo.findActiveKeys(userId)).extracting(DeviceKey::id).containsExactly(k.id());

        // Cập nhật: dùng khoá, gỡ thiết bị.
        repo.saveKey(k.used(T0.plusSeconds(5)));
        repo.saveDevice(d.revoked());
        assertThat(repo.findKeyByCredentialId(k.credentialId()).orElseThrow().lastUsedAt())
                .isEqualTo(T0.plusSeconds(5));
        assertThat(repo.findDevice(d.id()).orElseThrow().status()).isEqualTo(UserDevice.Status.REVOKED);
        assertThat(repo.findActiveDevices(userId)).isEmpty();
    }

    @Test
    void trung_credential_id_vi_pham_uq() {
        UUID userId = user();
        String cred = credentialId();
        key(device(userId, (byte) 1), cred);
        UserDevice other = device(userId, (byte) 2);

        // Hai lượt gắn song song: trả 409 IDN-4091 thay vì 500.
        expectIdentifierExists(() -> key(other, cred));
    }

    @Test
    void hai_khoa_active_cung_thiet_bi_vi_pham_uq() {
        UserDevice d = device(user(), (byte) 1);
        key(d, credentialId());

        expectIdentifierExists(() -> key(d, credentialId()));
    }

    @Test
    void trung_thiet_bi_cung_nguoi_dung_tra_4091() {
        UUID userId = user();
        device(userId, (byte) 1);

        expectIdentifierExists(() -> device(userId, (byte) 1));
    }

    @Test
    void ghi_lan_dung_chi_khi_con_active() {
        UserDevice d = device(user(), (byte) 1);
        DeviceKey k = key(d, credentialId());

        assertThat(repo.touchKey(k.id(), T0.plusSeconds(10))).isTrue();
        assertThat(repo.touchDevice(d.id(), T0.plusSeconds(10))).isTrue();
        // Mốc chỉ tiến lên.
        assertThat(repo.touchKey(k.id(), T0.plusSeconds(5))).isTrue();
        assertThat(repo.findKeyByCredentialId(k.credentialId()).orElseThrow().lastUsedAt())
                .isEqualTo(T0.plusSeconds(10));
        assertThat(repo.findDevice(d.id()).orElseThrow().lastSeenAt()).isEqualTo(T0.plusSeconds(10));

        repo.saveKey(repo.findKeyByCredentialId(k.credentialId()).orElseThrow().revoked());
        repo.saveDevice(repo.findDevice(d.id()).orElseThrow().revoked());
        assertThat(repo.touchKey(k.id(), T0.plusSeconds(20))).isFalse();
        assertThat(repo.touchDevice(d.id(), T0.plusSeconds(20))).isFalse();
        assertThat(repo.touchKey(UUID.randomUUID(), T0)).isFalse();

        DeviceKey keyAfter = repo.findKeyByCredentialId(k.credentialId()).orElseThrow();
        assertThat(keyAfter.status()).isEqualTo(DeviceKey.Status.REVOKED);
        assertThat(keyAfter.lastUsedAt()).isEqualTo(T0.plusSeconds(10));
        UserDevice deviceAfter = repo.findDevice(d.id()).orElseThrow();
        assertThat(deviceAfter.status()).isEqualTo(UserDevice.Status.REVOKED);
        assertThat(deviceAfter.lastSeenAt()).isEqualTo(T0.plusSeconds(10));
    }

    private static void expectIdentifierExists(Runnable action) {
        assertThatThrownBy(action::run).isInstanceOfSatisfying(DomainException.class,
                e -> assertThat(e.error()).isEqualTo(IdentityError.IDENTIFIER_EXISTS));
    }

    @Test
    void thay_khoa_thu_hoi_khoa_cu_truoc_khi_them_khoa_moi() {
        UserDevice d = device(user(), (byte) 1);
        DeviceKey old = key(d, credentialId());

        repo.saveKey(old.revoked());
        DeviceKey fresh = key(d, credentialId());

        assertThat(repo.findActiveKeys(d.userId())).extracting(DeviceKey::id).containsExactly(fresh.id());
    }

    @Test
    void xoa_het_theo_user() {
        UUID userId = user();
        UserDevice d = device(userId, (byte) 1);
        DeviceKey k = key(d, credentialId());
        UUID other = user();
        UserDevice keep = device(other, (byte) 1);
        key(keep, credentialId());

        // Phiên còn trỏ vào thiết bị phải được tách trước (FK RESTRICT).
        var sessions = new JdbcSessionRepository(jdbc);
        UUID sid = UUID.randomUUID();
        sessions.save(new AuthSession(sid, tenant, userId, "APP", null, List.of("devkey"), 2, T0, T0.plusSeconds(3600),
                null, null, T0, T0, null, d.id()));
        assertThatThrownBy(() -> repo.deleteAll(userId)).isInstanceOf(DataIntegrityViolationException.class);

        sessions.detachDevices(userId);
        repo.deleteAll(userId);
        repo.deleteAll(userId);

        assertThat(repo.findDevice(d.id())).isEmpty();
        assertThat(repo.findKeyByCredentialId(k.credentialId())).isEmpty();
        assertThat(repo.findActiveDevices(other)).hasSize(1);
        assertThat(repo.findActiveKeys(other)).hasSize(1);
    }
}
