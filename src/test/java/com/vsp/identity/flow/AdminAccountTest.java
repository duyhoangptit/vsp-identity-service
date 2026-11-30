package com.vsp.identity.flow;

import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.assertThatThrownBy;

import java.util.UUID;
import org.junit.jupiter.api.Test;
import com.vsp.identity.account.api.UserDisabledPayload;
import com.vsp.identity.account.api.UserEnabledPayload;
import com.vsp.identity.auth.api.RegisterCommand;
import com.vsp.identity.auth.api.RequestOtpCommand;
import com.vsp.identity.shared.kernel.DomainException;
import com.vsp.identity.shared.kernel.IdentityError;
import com.vsp.identity.shared.kernel.Topics;
import com.vsp.identity.support.Wiring;

class AdminAccountTest {

    private final Wiring w = new Wiring();
    private final UUID admin = UUID.randomUUID();

    private UUID register() {
        w.auth.requestLoginOtp(new RequestOtpCommand("CUSTOMER", "0912345678", "1.2.3.4"));
        return w.auth.register(new RegisterCommand("CUSTOMER", "0912345678", w.sender.lastCode, null, "APP", "dev-1",
                "1.2.3.4", "req-1", Wiring.requiredConsents())).userId();
    }

    @Test
    void vo_hieu_hoa_thu_hoi_phien_dat_moc_uid_va_phat_su_kien() {
        UUID userId = register();
        assertThat(w.sessions.listActive(userId)).hasSize(1);

        w.accounts.disable(userId, "NGHI_NGO_GIAN_LAN", admin);

        assertThat(w.accounts.findById(userId)).get().extracting(a -> a.active()).isEqualTo(false);
        assertThat(w.sessions.listActive(userId)).isEmpty();
        var events = w.outbox.messages.stream().filter(m -> m.topic().equals(Topics.USER_DISABLED)).toList();
        assertThat(events).hasSize(1);
        assertThat(events.get(0).payload()).isInstanceOfSatisfying(UserDisabledPayload.class, p -> {
            assertThat(p.userId()).isEqualTo(userId);
            assertThat(p.disabledBy()).isEqualTo(admin);
        });
    }

    @Test
    void khong_tu_vo_hieu_hoa_chinh_minh() {
        UUID userId = register();

        assertThatThrownBy(() -> w.accounts.disable(userId, "x", userId)).isInstanceOfSatisfying(DomainException.class,
                e -> assertThat(e.error()).isEqualTo(IdentityError.FORBIDDEN));
        assertThat(w.accounts.findById(userId)).get().extracting(a -> a.active()).isEqualTo(true);
    }

    @Test
    void kich_hoat_lai_tai_khoan_da_vo_hieu_hoa() {
        UUID userId = register();
        w.accounts.disable(userId, "x", admin);

        w.accounts.enable(userId, admin);
        w.accounts.enable(userId, admin);

        assertThat(w.accounts.findById(userId)).get().extracting(a -> a.active()).isEqualTo(true);
        var events = w.outbox.messages.stream().filter(m -> m.topic().equals(Topics.USER_ENABLED)).toList();
        assertThat(events).hasSize(1);
        assertThat(events.get(0).payload()).isInstanceOfSatisfying(UserEnabledPayload.class, p -> {
            assertThat(p.userId()).isEqualTo(userId);
            assertThat(p.enabledBy()).isEqualTo(admin);
            assertThat(p.at()).isNotNull();
        });
    }

    @Test
    void kich_hoat_tai_khoan_dang_hoat_dong_khong_phat_su_kien() {
        UUID userId = register();

        w.accounts.enable(userId, admin);

        assertThat(w.outbox.count(Topics.USER_ENABLED)).isZero();
    }

    @Test
    void tai_khoan_khong_ton_tai_tra_not_found() {
        assertThatThrownBy(() -> w.accounts.disable(UUID.randomUUID(), "x", admin))
                .isInstanceOfSatisfying(DomainException.class,
                        e -> assertThat(e.error()).isEqualTo(IdentityError.NOT_FOUND));
        assertThatThrownBy(() -> w.accounts.enable(UUID.randomUUID(), admin)).isInstanceOf(DomainException.class);
    }

    @Test
    void khoa_luu_ma_va_ghi_chu_kich_hoat_xoa_ca_hai() {
        UUID userId = register();

        w.accounts.disable(userId, "RESIGNED", "Nghỉ từ 01/12", admin);

        var detail = w.accounts.detail(userId).orElseThrow();
        assertThat(detail.disabledReason()).isEqualTo("RESIGNED");
        assertThat(detail.disabledNote()).isEqualTo("Nghỉ từ 01/12");

        w.accounts.enable(userId, admin);

        var after = w.accounts.detail(userId).orElseThrow();
        assertThat(after.disabledReason()).isNull();
        assertThat(after.disabledNote()).isNull();
    }
}
