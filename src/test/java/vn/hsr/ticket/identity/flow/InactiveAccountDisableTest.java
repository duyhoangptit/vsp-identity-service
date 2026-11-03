package vn.hsr.ticket.identity.flow;

import static org.assertj.core.api.Assertions.assertThat;

import java.time.Duration;
import java.util.List;
import java.util.UUID;
import org.junit.jupiter.api.Test;
import vn.hsr.ticket.identity.account.api.UserDisabledPayload;
import vn.hsr.ticket.identity.account.application.AccountService;
import vn.hsr.ticket.identity.session.api.OpenSessionCommand;
import vn.hsr.ticket.identity.shared.kernel.BatchResult;
import vn.hsr.ticket.identity.shared.kernel.Topics;
import vn.hsr.ticket.identity.support.Wiring;

/** Job {@code identity_disable_inactive} (BR-242). Realm nhân viên của Fakes là "STAFF" (id 2). */
class InactiveAccountDisableTest {

    private static final Duration INACTIVE = Duration.ofDays(90);

    private final Wiring w = new Wiring();

    private UUID staff() {
        UUID userId = w.accounts.createFederatedAccount("STAFF").id();
        w.sessions.open(new OpenSessionCommand(userId, 2, "BO", null, List.of("fed", "mfa"), 2, Duration.ofDays(200)));
        return userId;
    }

    @Test
    void khong_dang_nhap_qua_90_ngay_bi_vo_hieu_thu_hoi_phien_va_phat_su_kien() {
        UUID userId = staff();
        w.accounts.recordLogin(userId);
        w.clock.advance(INACTIVE.plusDays(1));

        BatchResult result = w.accounts.disableInactive("STAFF", INACTIVE, 100);

        assertThat(result).isEqualTo(new BatchResult(1, 0));
        assertThat(w.accounts.findById(userId)).get().extracting(a -> a.status()).isEqualTo("DISABLED");
        assertThat(w.accountRepository.findById(userId).orElseThrow().disabledReason())
                .isEqualTo(AccountService.INACTIVE_REASON);
        assertThat(w.sessions.listActive(userId)).isEmpty();
        assertThat(w.outbox.messages).filteredOn(m -> m.topic().equals(Topics.USER_DISABLED)).singleElement()
                .satisfies(m -> assertThat(m.payload()).isInstanceOfSatisfying(UserDisabledPayload.class, p -> {
                    assertThat(p.userId()).isEqualTo(userId);
                    assertThat(p.disabledBy()).isNull();
                }));
    }

    @Test
    void dang_nhap_trong_90_ngay_khong_bi_vo_hieu() {
        UUID userId = staff();
        w.clock.advance(Duration.ofDays(60));
        w.accounts.recordLogin(userId);
        w.clock.advance(Duration.ofDays(60));

        assertThat(w.accounts.disableInactive("STAFF", INACTIVE, 100)).isEqualTo(BatchResult.EMPTY);
        assertThat(w.accounts.findById(userId)).get().extracting(a -> a.active()).isEqualTo(true);
    }

    @Test
    void chua_dang_nhap_lan_nao_tinh_tu_luc_tao() {
        UUID fresh = staff();
        w.clock.advance(Duration.ofDays(89));
        assertThat(w.accounts.disableInactive("STAFF", INACTIVE, 100).done()).isZero();

        w.clock.advance(Duration.ofDays(2));
        assertThat(w.accounts.disableInactive("STAFF", INACTIVE, 100).done()).isOne();
        assertThat(w.accounts.findById(fresh)).get().extracting(a -> a.active()).isEqualTo(false);
    }

    @Test
    void chi_xet_realm_duoc_chi_dinh_khach_hang_khong_bi_vo_hieu() {
        UUID customer = w.accounts.createFederatedAccount("CUSTOMER").id();
        w.clock.advance(Duration.ofDays(365));

        assertThat(w.accounts.disableInactive("STAFF", INACTIVE, 100)).isEqualTo(BatchResult.EMPTY);
        assertThat(w.accounts.findById(customer)).get().extracting(a -> a.active()).isEqualTo(true);
    }

    @Test
    void chay_lai_khong_vo_hieu_va_phat_su_kien_lan_hai() {
        staff();
        w.clock.advance(INACTIVE.plusDays(1));
        w.accounts.disableInactive("STAFF", INACTIVE, 100);

        assertThat(w.accounts.disableInactive("STAFF", INACTIVE, 100)).isEqualTo(BatchResult.EMPTY);
        assertThat(w.outbox.count(Topics.USER_DISABLED)).isOne();
    }

    @Test
    void moi_luot_toi_da_batch_size_tai_khoan_luot_sau_xu_ly_tiep() {
        staff();
        staff();
        staff();
        w.clock.advance(INACTIVE.plusDays(1));

        assertThat(w.accounts.disableInactive("STAFF", INACTIVE, 2).done()).isEqualTo(2);
        assertThat(w.accounts.disableInactive("STAFF", INACTIVE, 2).done()).isOne();
    }

    @Test
    void mot_tai_khoan_loi_khong_lam_hong_ca_luot() {
        UUID first = staff();
        UUID second = staff();
        w.clock.advance(INACTIVE.plusDays(1));
        w.outbox.failOn(Topics.USER_DISABLED);

        BatchResult result = w.accounts.disableInactive("STAFF", INACTIVE, 100);

        assertThat(result).isEqualTo(new BatchResult(0, 2));
        // Transaction của từng tài khoản rollback: vẫn ACTIVE, lượt sau thử lại.
        assertThat(w.accounts.findById(first)).get().extracting(a -> a.active()).isEqualTo(true);
        assertThat(w.accounts.findById(second)).get().extracting(a -> a.active()).isEqualTo(true);
    }
}
