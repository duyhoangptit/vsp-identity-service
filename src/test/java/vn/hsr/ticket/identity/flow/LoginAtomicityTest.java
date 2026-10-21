package vn.hsr.ticket.identity.flow;

import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.assertThatThrownBy;

import java.time.Duration;
import java.util.List;
import org.junit.jupiter.api.Test;
import vn.hsr.ticket.identity.auth.api.OtpLoginCommand;
import vn.hsr.ticket.identity.auth.api.RegisterCommand;
import vn.hsr.ticket.identity.auth.api.RequestOtpCommand;
import vn.hsr.ticket.identity.shared.kernel.Topics;
import vn.hsr.ticket.identity.support.Wiring;

class LoginAtomicityTest {

    private final Wiring w = new Wiring();

    private void register() {
        w.auth.requestLoginOtp(new RequestOtpCommand("CUSTOMER", "0912345678", "1.2.3.4"));
        w.auth.register(new RegisterCommand("CUSTOMER", "0912345678", w.sender.lastCode, null, "APP", "dev-1",
                "1.2.3.4", "req-1", Wiring.requiredConsents()));
    }

    private void login() {
        w.auth.requestLoginOtp(new RequestOtpCommand("CUSTOMER", "0912345678", "1.2.3.4"));
        w.auth.loginWithOtp(new OtpLoginCommand("CUSTOMER", "0912345678", w.sender.lastCode, "APP", "dev-1",
                "1.2.3.4", "req-1"));
    }

    @Test
    void dang_nhap_nguoi_dung_cu_ghi_phien_va_su_kien_trong_mot_transaction() {
        register();
        w.clock.advance(Duration.ofMinutes(2));
        int before = w.uow.outermostRuns;
        login();
        assertThat(w.uow.outermostRuns - before).isEqualTo(1);
    }

    @Test
    void dang_ky_ghi_tai_khoan_phien_va_su_kien_trong_mot_transaction() {
        register();
        assertThat(w.uow.outermostRuns).isEqualTo(1);
    }

    @Test
    void loi_ghi_su_kien_dang_nhap_huy_ca_tai_khoan_va_phien() {
        w.outbox.failOn(Topics.LOGIN_SUCCEEDED);
        assertThatThrownBy(this::register).isInstanceOf(IllegalStateException.class);
        assertThat(w.accountRepository.findByIdentifier(1, vn.hsr.ticket.identity.account.domain.IdentifierType.PHONE,
                new byte[0])).isEmpty();
        assertThat(w.sessionRepository.size()).isZero();
        assertThat(w.outbox.count(Topics.USER_REGISTERED)).isZero();
        assertThat(w.outbox.count(Topics.LOGIN_SUCCEEDED)).isZero();
    }
}
