package vn.hsr.ticket.identity.policy;

import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.assertThatThrownBy;

import java.util.UUID;
import org.junit.jupiter.api.Test;
import vn.hsr.ticket.identity.policy.api.PolicyAdminApi.PolicyVersionView;
import vn.hsr.ticket.identity.policy.api.PolicyAdminApi.PublishPolicyCommand;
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
    private final UUID actor = UUID.randomUUID();

    private PolicyVersionView publish(String yaml, int expectedVersion) {
        return admin.publish(new PublishPolicyCommand(STAFF, yaml, expectedVersion, actor));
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
    void cong_bo_tao_version_moi_luu_tru_ban_cu_phat_su_kien_va_co_hieu_luc_ngay() {
        publish("session:\n  maxActivePerUser: 2\n", 0);
        // Nạp vào cache trước khi công bố bản kế: công bố phải xoá cache của instance này.
        assertThat(w.policies.forTenant(STAFF_ID).session().maxActivePerUser()).isEqualTo(2);

        PolicyVersionView v2 = publish("session:\n  maxActivePerUser: 4\n", 1);

        assertThat(v2.version()).isEqualTo(2);
        assertThat(v2.status()).isEqualTo("ACTIVE");
        assertThat(v2.createdBy()).isEqualTo(actor);
        assertThat(admin.current(STAFF).version()).isEqualTo(2);
        assertThat(admin.version(STAFF, 1).status()).isEqualTo("ARCHIVED");
        assertThat(w.policies.forTenant(STAFF_ID).session().maxActivePerUser()).isEqualTo(4);
        assertThat(w.outbox.count(Topics.POLICY_CHANGED)).isEqualTo(2);
        PolicyChangedPayload last = (PolicyChangedPayload) w.outbox.messages.getLast().payload();
        assertThat(last.tenant()).isEqualTo(STAFF);
        assertThat(last.version()).isEqualTo(2);
        assertThat(last.previousVersion()).isEqualTo(1);
        assertThat(last.changedBy()).isEqualTo(actor);
        assertThat(last.yamlSha256()).hasSize(64);
    }

    @Test
    void yaml_sai_bi_tu_choi_neu_truong_sai_va_khong_ghi_gi() {
        assertThatThrownBy(() -> publish("sso:\n  requireAmr: []\n", 0))
                .satisfies(e -> assertThat(code(e)).isEqualTo(IdentityError.VALIDATION_FAILED))
                .hasMessageContaining("sso.requireAmr");
        assertThatThrownBy(() -> publish("  ", 0))
                .satisfies(e -> assertThat(code(e)).isEqualTo(IdentityError.VALIDATION_FAILED));
        assertThatThrownBy(() -> publish("a: " + "x".repeat(64 * 1024), 0))
                .satisfies(e -> assertThat(code(e)).isEqualTo(IdentityError.VALIDATION_FAILED));

        assertThat(admin.history(STAFF)).isEmpty();
        assertThat(w.outbox.count(Topics.POLICY_CHANGED)).isZero();
    }

    @Test
    void version_dang_xem_da_cu_thi_409_khong_ghi_de() {
        publish("session:\n  maxActivePerUser: 2\n", 0);

        assertThatThrownBy(() -> publish("session:\n  maxActivePerUser: 4\n", 0))
                .satisfies(e -> assertThat(code(e)).isEqualTo(IdentityError.VERSION_CONFLICT));
        assertThat(admin.current(STAFF).version()).isEqualTo(1);
        assertThat(w.outbox.count(Topics.POLICY_CHANGED)).isEqualTo(1);
    }

    @Test
    void lich_su_moi_nhat_truoc_khong_kem_yaml_va_quay_lai_ban_cu_bang_cong_bo_lai() {
        String v1 = "session:\n  maxActivePerUser: 2\n";
        publish(v1, 0);
        publish("session:\n  maxActivePerUser: 4\n", 1);

        publish(admin.version(STAFF, 1).yaml(), 2);

        assertThat(admin.history(STAFF)).extracting(PolicyVersionView::version).containsExactly(3, 2, 1);
        assertThat(admin.history(STAFF)).allSatisfy(v -> assertThat(v.yaml()).isNull());
        assertThat(admin.current(STAFF).yaml()).isEqualTo(v1);
        assertThat(w.policies.forTenant(STAFF_ID).session().maxActivePerUser()).isEqualTo(2);
    }

    @Test
    void tenant_hoac_version_la_bao_khong_tim_thay() {
        assertThatThrownBy(() -> admin.version(STAFF, 9))
                .satisfies(e -> assertThat(code(e)).isEqualTo(IdentityError.NOT_FOUND));
        assertThatThrownBy(() -> admin.current("la"))
                .satisfies(e -> assertThat(code(e)).isEqualTo(IdentityError.NOT_FOUND));
    }
}
