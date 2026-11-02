package vn.hsr.ticket.identity.policy;

import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.assertThatThrownBy;

import java.time.Duration;
import java.util.UUID;
import org.junit.jupiter.api.Test;
import vn.hsr.ticket.identity.policy.api.PolicyAdminApi.PolicyVersionView;
import vn.hsr.ticket.identity.policy.api.PolicyAdminApi.ProposePolicyCommand;
import vn.hsr.ticket.identity.policy.api.PolicyChangedPayload;
import vn.hsr.ticket.identity.policy.application.PolicyAdminService;
import vn.hsr.ticket.identity.policy.infrastructure.yaml.YamlPolicyParser;
import vn.hsr.ticket.identity.shared.kernel.DomainException;
import vn.hsr.ticket.identity.shared.kernel.IdentityError;
import vn.hsr.ticket.identity.shared.kernel.Topics;
import vn.hsr.ticket.identity.support.Wiring;

class PolicyAdminServiceTest {

    private static final String STAFF = "STAFF";
    private static final int STAFF_ID = 2;

    private final Wiring w = new Wiring();
    private final PolicyAdminService admin = new PolicyAdminService(w.policyRepository, new YamlPolicyParser(),
            w.tenants, w.policies, w.outbox, w.uow, w.clock);
    private final UUID proposer = UUID.randomUUID();
    private final UUID approver = UUID.randomUUID();

    private PolicyVersionView propose(String yaml, int expectedVersion) {
        return admin.propose(new ProposePolicyCommand(STAFF, yaml, expectedVersion, proposer));
    }

    private static String sessions(int max) {
        return "session:\n  maxActivePerUser: " + max + "\n";
    }

    private static IdentityError code(Throwable t) {
        return ((DomainException) t).error();
    }

    @Test
    void chua_co_policy_thi_ban_hien_hanh_la_version_0() {
        PolicyVersionView current = admin.current(STAFF);

        assertThat(current.version()).isZero();
        assertThat(current.yaml()).isNull();
        assertThat(admin.history(STAFF)).isEmpty();
    }

    @Test
    void de_xuat_chua_co_hieu_luc_cho_toi_khi_nguoi_thu_hai_duyet() {
        PolicyVersionView draft = propose(sessions(2), 0);

        assertThat(draft.version()).isEqualTo(1);
        assertThat(draft.status()).isEqualTo("DRAFT");
        assertThat(draft.baseVersion()).isZero();
        assertThat(draft.createdBy()).isEqualTo(proposer);
        assertThat(admin.current(STAFF).version()).isZero();
        assertThat(w.policies.forTenant(STAFF_ID).session().maxActivePerUser()).isEqualTo(3);
        assertThat(w.outbox.count(Topics.POLICY_CHANGED)).isZero();

        w.clock.advance(Duration.ofMinutes(5));
        PolicyVersionView active = admin.approve(STAFF, 1, approver);

        assertThat(active.status()).isEqualTo("ACTIVE");
        assertThat(active.decidedBy()).isEqualTo(approver);
        assertThat(active.decidedAt()).isEqualTo(w.clock.instant());
        // Cache đã nạp mặc định ở trên: duyệt phải xoá cache của instance này.
        assertThat(w.policies.forTenant(STAFF_ID).session().maxActivePerUser()).isEqualTo(2);
        PolicyChangedPayload event = (PolicyChangedPayload) w.outbox.messages.getLast().payload();
        assertThat(event.version()).isEqualTo(1);
        assertThat(event.previousVersion()).isZero();
        assertThat(event.proposedBy()).isEqualTo(proposer);
        assertThat(event.approvedBy()).isEqualTo(approver);
        assertThat(event.yamlSha256()).hasSize(64);
    }

    @Test
    void nguoi_de_xuat_khong_tu_duyet_duoc() {
        propose(sessions(2), 0);

        assertThatThrownBy(() -> admin.approve(STAFF, 1, proposer))
                .satisfies(e -> assertThat(code(e)).isEqualTo(IdentityError.FORBIDDEN));
        assertThat(admin.version(STAFF, 1).status()).isEqualTo("DRAFT");
        assertThat(w.outbox.count(Topics.POLICY_CHANGED)).isZero();
    }

    @Test
    void duyet_luu_tru_ban_cu_va_chi_duyet_mot_lan() {
        propose(sessions(2), 0);
        admin.approve(STAFF, 1, approver);
        propose(sessions(4), 1);

        admin.approve(STAFF, 2, approver);

        assertThat(admin.version(STAFF, 1).status()).isEqualTo("ARCHIVED");
        assertThat(admin.current(STAFF).version()).isEqualTo(2);
        assertThat(((PolicyChangedPayload) w.outbox.messages.getLast().payload()).previousVersion()).isEqualTo(1);
        assertThatThrownBy(() -> admin.approve(STAFF, 2, UUID.randomUUID()))
                .satisfies(e -> assertThat(code(e)).isEqualTo(IdentityError.VALIDATION_FAILED));
    }

    @Test
    void moi_tenant_chi_mot_ban_cho_duyet() {
        propose(sessions(2), 0);

        assertThatThrownBy(() -> propose(sessions(4), 0))
                .satisfies(e -> assertThat(code(e)).isEqualTo(IdentityError.VERSION_CONFLICT))
                .hasMessageContaining("version 1");
    }

    @Test
    void ban_hien_hanh_doi_sau_luc_de_xuat_thi_khong_duyet_duoc() {
        propose(sessions(2), 0);
        // Ai đó đổi trực tiếp bằng SQL trong lúc bản đề xuất đang chờ.
        w.policyRepository.rejectDraft(STAFF_ID, 1, approver, w.clock.instant());
        w.policyRepository.put(STAFF_ID, sessions(5));
        propose(sessions(4), 2);
        w.policyRepository.put(STAFF_ID, sessions(6));

        assertThatThrownBy(() -> admin.approve(STAFF, 3, approver))
                .satisfies(e -> assertThat(code(e)).isEqualTo(IdentityError.VERSION_CONFLICT));
    }

    @Test
    void version_dang_xem_da_cu_thi_409() {
        propose(sessions(2), 0);
        admin.approve(STAFF, 1, approver);

        assertThatThrownBy(() -> propose(sessions(4), 0))
                .satisfies(e -> assertThat(code(e)).isEqualTo(IdentityError.VERSION_CONFLICT));
    }

    @Test
    void tu_choi_hoac_tu_rut_roi_de_xuat_lai_duoc() {
        propose(sessions(2), 0);

        admin.reject(STAFF, 1, proposer);

        assertThat(admin.version(STAFF, 1).status()).isEqualTo("REJECTED");
        assertThat(admin.version(STAFF, 1).decidedBy()).isEqualTo(proposer);
        assertThatThrownBy(() -> admin.approve(STAFF, 1, approver))
                .satisfies(e -> assertThat(code(e)).isEqualTo(IdentityError.VALIDATION_FAILED));
        assertThatThrownBy(() -> admin.reject(STAFF, 1, approver))
                .satisfies(e -> assertThat(code(e)).isEqualTo(IdentityError.VALIDATION_FAILED));
        assertThat(propose(sessions(4), 0).version()).isEqualTo(2);
        assertThat(admin.current(STAFF).version()).isZero();
    }

    @Test
    void yaml_sai_bi_tu_choi_neu_truong_sai_va_khong_ghi_gi() {
        assertThatThrownBy(() -> propose("sso:\n  requireAmr: []\n", 0))
                .satisfies(e -> assertThat(code(e)).isEqualTo(IdentityError.VALIDATION_FAILED))
                .hasMessageContaining("sso.requireAmr");
        assertThatThrownBy(() -> propose("  ", 0))
                .satisfies(e -> assertThat(code(e)).isEqualTo(IdentityError.VALIDATION_FAILED));
        assertThatThrownBy(() -> propose("a: " + "x".repeat(64 * 1024), 0))
                .satisfies(e -> assertThat(code(e)).isEqualTo(IdentityError.VALIDATION_FAILED));

        assertThat(admin.history(STAFF)).isEmpty();
    }

    @Test
    void lich_su_moi_nhat_truoc_khong_kem_yaml_va_quay_lai_ban_cu_bang_de_xuat_lai() {
        String v1 = sessions(2);
        propose(v1, 0);
        admin.approve(STAFF, 1, approver);
        propose(sessions(4), 1);
        admin.approve(STAFF, 2, approver);

        propose(admin.version(STAFF, 1).yaml(), 2);
        admin.approve(STAFF, 3, approver);

        assertThat(admin.history(STAFF)).extracting(PolicyVersionView::version).containsExactly(3, 2, 1);
        assertThat(admin.history(STAFF)).allSatisfy(v -> assertThat(v.yaml()).isNull());
        assertThat(admin.current(STAFF).yaml()).isEqualTo(v1);
        assertThat(w.policies.forTenant(STAFF_ID).session().maxActivePerUser()).isEqualTo(2);
    }

    @Test
    void tenant_hoac_version_la_bao_khong_tim_thay() {
        assertThatThrownBy(() -> admin.version(STAFF, 9))
                .satisfies(e -> assertThat(code(e)).isEqualTo(IdentityError.NOT_FOUND));
        assertThatThrownBy(() -> admin.approve(STAFF, 9, approver))
                .satisfies(e -> assertThat(code(e)).isEqualTo(IdentityError.NOT_FOUND));
        assertThatThrownBy(() -> admin.current("la"))
                .satisfies(e -> assertThat(code(e)).isEqualTo(IdentityError.NOT_FOUND));
    }
}
