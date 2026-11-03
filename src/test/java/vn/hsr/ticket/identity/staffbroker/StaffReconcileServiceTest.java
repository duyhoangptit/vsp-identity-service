package vn.hsr.ticket.identity.staffbroker;

import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.assertThatThrownBy;

import java.util.ArrayList;
import java.util.List;
import java.util.Map;
import java.util.UUID;
import org.junit.jupiter.api.Test;
import vn.hsr.ticket.identity.federation.api.IdpConfigView;
import vn.hsr.ticket.identity.shared.kernel.DomainException;
import vn.hsr.ticket.identity.shared.kernel.IdentityError;
import vn.hsr.ticket.identity.shared.kernel.Topics;
import vn.hsr.ticket.identity.staffbroker.api.StaffReconcileApi.StaffReconcileResult;
import vn.hsr.ticket.identity.staffbroker.application.StaffReconcileService;
import vn.hsr.ticket.identity.staffbroker.domain.IdpUserDirectoryPort.IdpUser;
import vn.hsr.ticket.identity.support.Fakes;
import vn.hsr.ticket.identity.support.Wiring;

/** Job {@code identity_staff_reconcile}. */
class StaffReconcileServiceTest {

    private static final String ISSUER = "https://sso.test/application/o/ticket/";

    private final Wiring w = new Wiring();
    private final List<IdpUser> idpUsers = new ArrayList<>();
    private final Fakes.MemoryFederation federation = new Fakes.MemoryFederation();
    private String lastIssuer;
    private final StaffReconcileService reconcile = new StaffReconcileService("STAFF", federation, w.accounts,
            issuer -> {
                lastIssuer = issuer;
                return List.copyOf(idpUsers);
            }, 2);

    StaffReconcileServiceTest() {
        federation.idp = new IdpConfigView("AUTHENTIK", "client", null, ISSUER, List.of(), Map.of());
    }

    private UUID staff(String subject, boolean activeAtIdp) {
        UUID userId = w.accounts.createFederatedAccount("STAFF").id();
        federation.link("STAFF", userId, "AUTHENTIK", ISSUER, subject);
        idpUsers.add(new IdpUser(subject, activeAtIdp));
        return userId;
    }

    private boolean active(UUID userId) {
        return w.accounts.findById(userId).orElseThrow().active();
    }

    @Test
    void nhan_vien_bi_authentik_khoa_hoac_xoa_thi_bi_vo_hieu() {
        UUID kept = staff("sub-1", true);
        UUID locked = staff("sub-2", false);
        UUID deleted = staff("sub-3", true);
        idpUsers.removeIf(u -> u.subject().equals("sub-3"));

        StaffReconcileResult result = reconcile.reconcile();

        assertThat(result).isEqualTo(new StaffReconcileResult(3, 2, 0, null));
        assertThat(lastIssuer).isEqualTo(ISSUER);
        assertThat(active(kept)).isTrue();
        assertThat(active(locked)).isFalse();
        assertThat(active(deleted)).isFalse();
        assertThat(w.outbox.count(Topics.USER_DISABLED)).isEqualTo(2);
    }

    @Test
    void tai_khoan_da_vo_hieu_khong_bi_vo_hieu_lai() {
        UUID locked = staff("sub-1", false);
        staff("sub-2", true);
        reconcile.reconcile();

        StaffReconcileResult again = reconcile.reconcile();

        assertThat(again.disabled()).isZero();
        assertThat(active(locked)).isFalse();
        assertThat(w.outbox.count(Topics.USER_DISABLED)).isOne();
    }

    @Test
    void authentik_tra_danh_sach_rong_thi_dung_khong_vo_hieu_ai() {
        UUID a = staff("sub-1", true);
        idpUsers.clear();

        StaffReconcileResult result = reconcile.reconcile();

        assertThat(result.abortedReason()).isNotNull();
        assertThat(result.disabled()).isZero();
        assertThat(active(a)).isTrue();
    }

    @Test
    void vuot_nguong_an_toan_thi_dung_khong_vo_hieu_ai() {
        UUID a = staff("sub-1", false);
        UUID b = staff("sub-2", false);
        UUID c = staff("sub-3", false);
        staff("sub-4", true);

        StaffReconcileResult result = reconcile.reconcile();

        assertThat(result.abortedReason()).contains("3");
        assertThat(active(a) && active(b) && active(c)).isTrue();
        assertThat(w.outbox.count(Topics.USER_DISABLED)).isZero();
    }

    @Test
    void chua_cau_hinh_idp_tra_dependency_unavailable() {
        federation.idp = null;

        assertThatThrownBy(reconcile::reconcile).isInstanceOfSatisfying(DomainException.class,
                e -> assertThat(e.error()).isEqualTo(IdentityError.DEPENDENCY_UNAVAILABLE));
    }

    @Test
    void tai_khoan_tao_truoc_chua_sso_khong_bi_xet() {
        UUID provisioned = w.accounts.createProvisionedAccount("STAFF").id();
        staff("sub-1", true);

        assertThat(reconcile.reconcile()).isEqualTo(new StaffReconcileResult(1, 0, 0, null));
        assertThat(w.accounts.findById(provisioned).orElseThrow().status()).isEqualTo("PENDING");
    }
}
