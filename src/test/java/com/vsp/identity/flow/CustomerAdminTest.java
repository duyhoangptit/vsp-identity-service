package com.vsp.identity.flow;

import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.assertThatThrownBy;

import java.util.ArrayList;
import java.util.Collections;
import java.util.List;
import java.util.UUID;
import org.junit.jupiter.api.Test;
import com.vsp.identity.account.api.ContactType;
import com.vsp.identity.account.api.CustomerAccessedPayload;
import com.vsp.identity.account.api.UserEnabledPayload;
import com.vsp.identity.account.api.CustomerAdminApi.CustomerStatus;
import com.vsp.identity.account.application.CustomerAdminService;
import com.vsp.identity.auth.api.RegisterCommand;
import com.vsp.identity.auth.api.RequestOtpCommand;
import com.vsp.identity.shared.kernel.DomainException;
import com.vsp.identity.shared.kernel.IdentityError;
import com.vsp.identity.shared.kernel.Topics;
import com.vsp.identity.support.Fakes;
import com.vsp.identity.support.Wiring;

class CustomerAdminTest {

    private static final UUID AGENT = UUID.fromString("0190c7a0-0000-7000-8000-000000000001");

    private final Wiring w = new Wiring();
    private final CustomerAdminService customers = new CustomerAdminService(w.accountRepository, w.accounts,
            w.tenants, new Fakes.HmacCipher(), w.federation, w.outbox, w.uow, w.clock, "CUSTOMER");

    private UUID register(String phone) {
        w.auth.requestLoginOtp(new RequestOtpCommand("CUSTOMER", phone, "1.2.3.4"));
        return w.auth.register(new RegisterCommand("CUSTOMER", phone, w.sender.lastCode, null, "APP", "dev-1",
                "1.2.3.4", "req-" + phone, Wiring.requiredConsents())).userId();
    }

    private UUID staff() {
        return w.accounts.createProvisionedAccount("STAFF").id();
    }

    private static void assertError(Runnable call, IdentityError error) {
        assertThatThrownBy(call::run)
                .isInstanceOfSatisfying(DomainException.class, e -> assertThat(e.error()).isEqualTo(error));
    }

    @Test
    void tra_theo_sdt_tra_trang_thai_va_ghi_dau_vet() {
        UUID userId = register("0912345678");

        var found = customers.lookupByPhone("+84912345678", "customer");

        assertThat(found).contains(new CustomerStatus(userId, "ACTIVE"));
        var audit = w.outbox.messages.stream().filter(m -> m.topic().equals(Topics.CUSTOMER_ACCESSED)).toList();
        assertThat(audit).hasSize(1);
        assertThat(audit.get(0).payload()).isInstanceOfSatisfying(CustomerAccessedPayload.class, p -> {
            assertThat(p.userId()).isEqualTo(userId);
            assertThat(p.caller()).isEqualTo("customer");
            assertThat(p.kind()).isEqualTo("LOOKUP");
        });
        assertThat(audit.get(0).payload().toString()).doesNotContain("912345678");
    }

    @Test
    void tra_sdt_khong_co_tai_khoan_tra_rong_va_khong_ghi_dau_vet() {
        assertThat(customers.lookupByPhone("0987654321", "customer")).isEmpty();
        assertThat(w.outbox.count(Topics.CUSTOMER_ACCESSED)).isZero();
    }

    @Test
    void khong_ghi_duoc_dau_vet_thi_khong_tra_du_lieu() {
        UUID userId = register("0912345678");
        w.outbox.failOn(Topics.CUSTOMER_ACCESSED);

        assertThatThrownBy(() -> customers.lookupByPhone("0912345678", "customer"))
                .isInstanceOf(IllegalStateException.class);
        assertThatThrownBy(() -> customers.detail(userId, "customer")).isInstanceOf(IllegalStateException.class);
    }

    @Test
    void trang_thai_theo_lo_bo_qua_id_la_va_nhan_vien_giu_thu_tu() {
        UUID a = register("0912345678");
        UUID b = register("0912345679");
        UUID unknown = UUID.randomUUID();

        var rows = customers.statuses(List.of(b, staff(), unknown, a, b));

        assertThat(rows).containsExactly(new CustomerStatus(b, "ACTIVE"), new CustomerStatus(a, "ACTIVE"));
        assertThat(customers.statuses(List.of())).isEmpty();
    }

    @Test
    void trang_thai_qua_50_id_hoac_co_null_bi_tu_choi() {
        List<UUID> tooMany = new ArrayList<>();
        for (int i = 0; i < 51; i++) {
            tooMany.add(UUID.randomUUID());
        }
        assertError(() -> customers.statuses(tooMany), IdentityError.VALIDATION_FAILED);
        assertError(() -> customers.statuses(Collections.singletonList(null)), IdentityError.VALIDATION_FAILED);
    }

    @Test
    void chi_tiet_che_sdt_email_va_liet_ke_provider() {
        UUID userId = register("0912345678");
        w.accounts.changeContact(userId, ContactType.EMAIL, "nguyen.van.a@example.com");
        w.federation.link("CUSTOMER", userId, "GOOGLE", "https://accounts.google.com", "sub-1");

        var detail = customers.detail(userId, "customer").orElseThrow();

        assertThat(detail.status()).isEqualTo("ACTIVE");
        assertThat(detail.phoneMasked()).isEqualTo("+84******678");
        assertThat(detail.emailMasked()).isEqualTo("n***@example.com");
        assertThat(detail.federatedProviders()).containsExactly("GOOGLE");
        assertThat(detail.createdAt()).isNotNull();
        assertThat(w.outbox.messages.stream().filter(m -> m.topic().equals(Topics.CUSTOMER_ACCESSED))
                .map(m -> ((CustomerAccessedPayload) m.payload()).kind())).containsExactly("DETAIL");
    }

    @Test
    void tai_khoan_nhan_vien_coi_nhu_khong_ton_tai() {
        UUID staffId = staff();

        assertThat(customers.detail(staffId, "customer")).isEmpty();
        assertError(() -> customers.disable(staffId, "FRAUD", AGENT), IdentityError.NOT_FOUND);
        assertError(() -> customers.enable(staffId, AGENT), IdentityError.NOT_FOUND);
        assertThat(w.outbox.count(Topics.USER_DISABLED)).isZero();
        assertThat(w.outbox.count(Topics.CUSTOMER_ACCESSED)).isZero();
    }

    @Test
    void vo_hieu_hoa_thu_hoi_phien_phat_su_kien_va_idempotent() {
        UUID userId = register("0912345678");

        customers.disable(userId, "FRAUD_SUSPECTED", AGENT);
        customers.disable(userId, "FRAUD_SUSPECTED", AGENT);

        var detail = customers.detail(userId, "customer").orElseThrow();
        assertThat(detail.status()).isEqualTo("DISABLED");
        assertThat(detail.disabledReason()).isEqualTo("FRAUD_SUSPECTED");
        assertThat(w.outbox.count(Topics.USER_DISABLED)).isEqualTo(1);
        assertThat(w.sessionRepository.findActiveByUser(userId)).isEmpty();
    }

    @Test
    void kich_hoat_lai_tai_khoan_va_idempotent() {
        UUID userId = register("0912345678");
        customers.disable(userId, "FRAUD_SUSPECTED", AGENT);

        customers.enable(userId, AGENT);
        customers.enable(userId, AGENT);

        assertThat(customers.statuses(List.of(userId))).containsExactly(new CustomerStatus(userId, "ACTIVE"));
        var events = w.outbox.messages.stream().filter(m -> m.topic().equals(Topics.USER_ENABLED)).toList();
        assertThat(events).hasSize(1);
        assertThat(events.get(0).payload()).isInstanceOfSatisfying(UserEnabledPayload.class,
                p -> assertThat(p.enabledBy()).isEqualTo(AGENT));
    }

    @Test
    void tai_khoan_khong_ton_tai_tra_not_found() {
        assertError(() -> customers.disable(UUID.randomUUID(), "FRAUD", AGENT), IdentityError.NOT_FOUND);
        assertError(() -> customers.enable(UUID.randomUUID(), AGENT), IdentityError.NOT_FOUND);
    }

    @Test
    void ly_do_rong_hoac_thieu_nguoi_thao_tac_bi_tu_choi() {
        UUID userId = register("0912345678");
        assertError(() -> customers.disable(userId, " ", AGENT), IdentityError.VALIDATION_FAILED);
        assertError(() -> customers.disable(userId, "FRAUD", null), IdentityError.VALIDATION_FAILED);
        assertError(() -> customers.enable(userId, null), IdentityError.VALIDATION_FAILED);
    }
}
