package vn.hsr.ticket.identity.token;

import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.assertThatThrownBy;

import java.time.Duration;
import java.util.ArrayList;
import java.util.HashSet;
import java.util.List;
import java.util.Set;
import java.util.UUID;
import org.junit.jupiter.api.Test;
import vn.hsr.ticket.identity.shared.kernel.DomainException;
import vn.hsr.ticket.identity.shared.kernel.IdentityError;
import vn.hsr.ticket.identity.shared.kernel.Topics;
import vn.hsr.ticket.identity.token.api.SigningKeyAdminApi.SigningKeyActivatedPayload;
import vn.hsr.ticket.identity.token.api.SigningKeyAdminApi.SigningKeyView;
import vn.hsr.ticket.identity.token.application.SigningKeyService;
import vn.hsr.ticket.identity.token.domain.KeyRotationTimings;
import vn.hsr.ticket.identity.token.domain.KeyVaultPort;
import vn.hsr.ticket.identity.token.domain.SigningKey;
import vn.hsr.ticket.identity.token.domain.SigningKeyRepository;
import vn.hsr.ticket.identity.support.Wiring;

class SigningKeyServiceTest {

    private static final KeyRotationTimings TIMINGS = KeyRotationTimings.of(Duration.ofSeconds(30), Duration.ofDays(90));
    private static final String STAFF = "STAFF";

    /** Kho khoá giả: mỗi lần tạo là một phiên bản mới; tenant trong {@link #down} thì lỗi như Vault không gọi được. */
    static final class FakeVault implements KeyVaultPort {
        final Set<String> down = new HashSet<>();
        int versions;

        @Override
        public NewKeyVersion createVersion(String tenantCode) {
            if (down.contains(tenantCode)) {
                throw new DomainException(IdentityError.DEPENDENCY_UNAVAILABLE);
            }
            versions++;
            String name = "identity-jwt-" + tenantCode;
            return new NewKeyVersion(name + "-v" + versions, "PEM-" + versions,
                    "vault-transit:" + name + ":" + versions);
        }
    }

    static final class MemoryKeys implements SigningKeyRepository {
        final List<SigningKey> rows = new ArrayList<>();

        @Override
        public List<SigningKey> findPublished(int tenantId) {
            return rows.stream().filter(k -> k.tenantId() == tenantId && k.published()).toList();
        }

        @Override
        public List<SigningKey> lockPublished(int tenantId) {
            return findPublished(tenantId);
        }

        @Override
        public void insert(SigningKey key) {
            boolean pendingExists = rows.stream().anyMatch(k -> k.tenantId() == key.tenantId()
                    && k.status() == SigningKey.Status.PENDING);
            if (pendingExists || rows.stream().anyMatch(k -> k.kid().equals(key.kid()))) {
                throw new DomainException(IdentityError.VERSION_CONFLICT);
            }
            rows.add(key);
        }

        @Override
        public void update(SigningKey key) {
            rows.replaceAll(k -> k.tenantId() == key.tenantId() && k.kid().equals(key.kid()) ? key : k);
        }
    }

    private final Wiring w = new Wiring();
    private final FakeVault vault = new FakeVault();
    private final MemoryKeys keys = new MemoryKeys();
    private final SigningKeyService service = new SigningKeyService(keys, vault, w.tenants, w.outbox, w.uow,
            w.clock, TIMINGS);

    private SigningKeyView only(String status) {
        return service.list(STAFF).stream().filter(k -> k.status().equals(status)).findFirst().orElseThrow();
    }

    private static IdentityError code(Throwable t) {
        return ((DomainException) t).error();
    }

    @Test
    void realm_chua_co_khoa_thi_job_tao_va_dung_ngay() {
        assertThat(service.advanceAll()).isEmpty();

        assertThat(service.list(STAFF)).singleElement().satisfies(k -> {
            assertThat(k.status()).isEqualTo("ACTIVE");
            assertThat(k.signFromAt()).isEqualTo(w.clock.instant());
        });
        assertThat(service.list("CUSTOMER")).singleElement()
                .satisfies(k -> assertThat(k.status()).isEqualTo("ACTIVE"));
        assertThat(w.outbox.count(Topics.SIGNING_KEY_CREATED)).isEqualTo(2);
        assertThat(w.outbox.count(Topics.SIGNING_KEY_ACTIVATED)).isEqualTo(2);

        service.advanceAll();
        assertThat(vault.versions).isEqualTo(2);
    }

    @Test
    void xoay_khoa_cho_cache_jwks_roi_moi_ky_khoa_cu_giu_25_phut_cong_chu_ky_lam_moi() {
        service.advanceAll();
        String oldKid = only("ACTIVE").kid();
        UUID admin = UUID.randomUUID();

        SigningKeyView pending = service.rotate(STAFF, admin);

        assertThat(pending.status()).isEqualTo("PENDING");
        assertThat(pending.signFromAt()).isEqualTo(w.clock.instant().plus(Duration.ofMinutes(10).plusSeconds(30)));
        // Chưa đủ thời gian chờ: khoá cũ vẫn ký, khoá mới đã có trong JWKS.
        w.clock.advance(Duration.ofMinutes(10));
        service.advanceAll();
        assertThat(only("ACTIVE").kid()).isEqualTo(oldKid);
        assertThat(service.list(STAFF)).hasSize(2);

        w.clock.advance(Duration.ofSeconds(30));
        service.advanceAll();

        assertThat(only("ACTIVE").kid()).isEqualTo(pending.kid());
        SigningKeyView old = only("VERIFY_ONLY");
        assertThat(old.kid()).isEqualTo(oldKid);
        assertThat(old.signUntilAt()).isEqualTo(w.clock.instant());
        assertThat(old.retireAt()).isEqualTo(w.clock.instant().plus(Duration.ofMinutes(25).plusSeconds(30)));
        SigningKeyActivatedPayload event = (SigningKeyActivatedPayload) w.outbox.messages.getLast().payload();
        assertThat(event.kid()).isEqualTo(pending.kid());
        assertThat(event.previousKid()).isEqualTo(oldKid);

        w.clock.advance(Duration.ofMinutes(25));
        service.advanceAll();
        assertThat(service.list(STAFF)).hasSize(2);
        w.clock.advance(Duration.ofSeconds(30));
        service.advanceAll();
        assertThat(service.list(STAFF)).extracting(SigningKeyView::kid).containsExactly(pending.kid());
    }

    @Test
    void dang_co_khoa_cho_thi_khong_xoay_them() {
        service.advanceAll();
        service.rotate(STAFF, UUID.randomUUID());

        assertThatThrownBy(() -> service.rotate(STAFF, UUID.randomUUID()))
                .satisfies(e -> assertThat(code(e)).isEqualTo(IdentityError.VERSION_CONFLICT));
        assertThat(vault.versions).isEqualTo(3);
    }

    @Test
    void khoa_qua_tuoi_thi_job_tu_xoay() {
        service.advanceAll();
        w.clock.advance(Duration.ofDays(90).minusSeconds(1));
        service.advanceAll();
        assertThat(service.list(STAFF)).hasSize(1);

        w.clock.advance(Duration.ofSeconds(1));
        service.advanceAll();

        assertThat(only("PENDING").signFromAt()).isEqualTo(w.clock.instant().plus(TIMINGS.publishLead()));
    }

    @Test
    void vault_loi_o_mot_realm_khong_chan_realm_khac_va_khong_ghi_gi() {
        vault.down.add(STAFF);

        assertThat(service.advanceAll()).singleElement().satisfies(f -> {
            assertThat(f.tenant()).isEqualTo(STAFF);
            assertThat(f.cause()).isInstanceOfSatisfying(DomainException.class,
                    e -> assertThat(e.error()).isEqualTo(IdentityError.DEPENDENCY_UNAVAILABLE));
        });

        assertThat(service.list(STAFF)).isEmpty();
        assertThat(service.list("CUSTOMER")).hasSize(1);
        assertThatThrownBy(() -> service.rotate(STAFF, UUID.randomUUID()))
                .satisfies(e -> assertThat(code(e)).isEqualTo(IdentityError.DEPENDENCY_UNAVAILABLE));
    }

    @Test
    void pod_khac_vua_tao_khoa_thi_van_chuyen_trang_thai() {
        service.advanceAll();
        w.clock.advance(Duration.ofDays(90));
        // Pod khác chèn khoá PENDING đúng lúc pod này đọc danh sách: insert của pod này đụng chỉ mục duy nhất.
        SigningKeyRepository racing = new SigningKeyRepository() {
            @Override
            public List<SigningKey> findPublished(int tenantId) {
                return keys.findPublished(tenantId).stream()
                        .filter(k -> k.status() != SigningKey.Status.PENDING).toList();
            }

            @Override
            public List<SigningKey> lockPublished(int tenantId) {
                return keys.lockPublished(tenantId);
            }

            @Override
            public void insert(SigningKey key) {
                keys.insert(key);
            }

            @Override
            public void update(SigningKey key) {
                keys.update(key);
            }
        };
        service.advanceAll();
        var other = new SigningKeyService(racing, vault, w.tenants, w.outbox, w.uow, w.clock, TIMINGS);
        w.clock.advance(TIMINGS.publishLead());

        assertThat(other.advanceAll()).isEmpty();
        assertThat(only("ACTIVE").status()).isEqualTo("ACTIVE");
        assertThat(service.list(STAFF)).extracting(SigningKeyView::status).containsExactlyInAnyOrder("ACTIVE",
                "VERIFY_ONLY");
    }
}
