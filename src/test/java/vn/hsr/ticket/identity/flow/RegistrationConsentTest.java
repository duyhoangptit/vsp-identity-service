package vn.hsr.ticket.identity.flow;

import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.assertThatThrownBy;

import java.time.Instant;
import java.util.ArrayList;
import java.util.List;
import org.junit.jupiter.api.Test;
import vn.hsr.ticket.identity.account.api.ConsentAcceptance;
import vn.hsr.ticket.identity.account.api.UserRegisteredPayload;
import vn.hsr.ticket.identity.auth.api.RegisterCommand;
import vn.hsr.ticket.identity.auth.api.RequestOtpCommand;
import vn.hsr.ticket.identity.shared.kernel.DomainException;
import vn.hsr.ticket.identity.shared.kernel.IdentityError;
import vn.hsr.ticket.identity.shared.kernel.Topics;
import vn.hsr.ticket.identity.support.Fakes;
import vn.hsr.ticket.identity.support.Wiring;

class RegistrationConsentTest {

    private final Wiring w = new Wiring();

    private RegisterCommand register(String otp, List<ConsentAcceptance> consents) {
        return new RegisterCommand("CUSTOMER", "0912345678", otp, null, "APP", "dev-1", "1.2.3.4", "req-1", consents);
    }

    private void requestOtp() {
        w.auth.requestLoginOtp(new RequestOtpCommand("CUSTOMER", "0912345678", "1.2.3.4"));
    }

    private void assertRejected(List<ConsentAcceptance> consents, IdentityError expected) {
        requestOtp();
        assertThatThrownBy(() -> w.auth.register(register(w.sender.lastCode, consents)))
                .isInstanceOfSatisfying(DomainException.class, e -> assertThat(e.error()).isEqualTo(expected));
        assertThat(w.outbox.count(Topics.USER_REGISTERED)).isZero();
    }

    @Test
    void tat_doi_chieu_danh_muc_thi_nhan_consent_bat_ky_nhung_van_kiem_dinh_dang() {
        var lax = new Wiring(false);
        lax.auth.requestLoginOtp(new RequestOtpCommand("CUSTOMER", "0912345678", "1.2.3.4"));
        lax.auth.register(register(lax.sender.lastCode, List.of(new ConsentAcceptance("UNKNOWN_PURPOSE", "v9", null))));

        assertThat(lax.outbox.count(Topics.USER_REGISTERED)).isOne();
        var payload = (UserRegisteredPayload) lax.outbox.messages.stream()
                .filter(m -> m.topic().equals(Topics.USER_REGISTERED)).findFirst().orElseThrow().payload();
        assertThat(payload.consents()).singleElement()
                .satisfies(c -> assertThat(c.acceptedAt()).isEqualTo(lax.clock.instant()));

        var other = new Wiring(false);
        other.auth.requestLoginOtp(new RequestOtpCommand("CUSTOMER", "0912345678", "1.2.3.4"));
        var dup = new ConsentAcceptance("TERMS_OF_SERVICE", "v1", null);
        assertThatThrownBy(() -> other.auth.register(register(other.sender.lastCode, List.of(dup, dup))))
                .isInstanceOfSatisfying(DomainException.class,
                        e -> assertThat(e.error()).isEqualTo(IdentityError.VALIDATION_FAILED));
    }

    @Test
    void thieu_consent_bat_buoc_bi_tu_choi() {
        assertRejected(List.of(new ConsentAcceptance("TERMS_OF_SERVICE", "v1", null)),
                IdentityError.CONSENT_REQUIRED);
    }

    @Test
    void danh_sach_consent_null_hoac_rong_bi_tu_choi() {
        assertRejected(null, IdentityError.CONSENT_REQUIRED);
        w.clock.advance(java.time.Duration.ofMinutes(2));
        assertRejected(List.of(), IdentityError.CONSENT_REQUIRED);
    }

    @Test
    void phien_ban_van_ban_cu_bi_tu_choi() {
        assertRejected(List.of(new ConsentAcceptance("TERMS_OF_SERVICE", "v0", null),
                new ConsentAcceptance("PRIVACY_POLICY", "v1", null)), IdentityError.CONSENT_REQUIRED);
    }

    @Test
    void ma_consent_la_hoac_trung_hoac_sai_dinh_dang_bi_tu_choi() {
        var terms = new ConsentAcceptance("TERMS_OF_SERVICE", "v1", null);
        var privacy = new ConsentAcceptance("PRIVACY_POLICY", "v1", null);
        assertRejected(List.of(terms, privacy, new ConsentAcceptance("KHONG_CO", "v1", null)),
                IdentityError.VALIDATION_FAILED);
        w.clock.advance(java.time.Duration.ofMinutes(2));
        assertRejected(List.of(terms, privacy, terms), IdentityError.VALIDATION_FAILED);
        w.clock.advance(java.time.Duration.ofMinutes(2));
        assertRejected(List.of(terms, privacy, new ConsentAcceptance("terms; drop", "v1", null)),
                IdentityError.VALIDATION_FAILED);
    }

    @Test
    void qua_nhieu_consent_bi_tu_choi() {
        List<ConsentAcceptance> many = new ArrayList<>(Wiring.requiredConsents());
        for (int i = 0; i < 20; i++) {
            many.add(new ConsentAcceptance("MARKETING", "v1", null));
        }
        assertRejected(many, IdentityError.VALIDATION_FAILED);
    }

    @Test
    void consent_bi_tu_choi_khong_lam_mat_otp_va_khong_tao_tai_khoan() {
        requestOtp();
        String code = w.sender.lastCode;
        assertThatThrownBy(() -> w.auth.register(register(code, List.of()))).isInstanceOf(DomainException.class);
        var result = w.auth.register(register(code, Wiring.requiredConsents()));
        assertThat(result.newUser()).isTrue();
    }

    @Test
    void thoi_diem_dong_y_do_server_dat_khong_tin_client() {
        requestOtp();
        Instant forged = Instant.parse("2001-01-01T00:00:00Z");
        w.auth.register(register(w.sender.lastCode, List.of(new ConsentAcceptance("TERMS_OF_SERVICE", "v1", forged),
                new ConsentAcceptance("PRIVACY_POLICY", "v1", forged),
                new ConsentAcceptance("MARKETING", "v1", forged))));
        var payload = (UserRegisteredPayload) w.outbox.messages.stream()
                .filter(m -> m.topic().equals(Topics.USER_REGISTERED)).findFirst().orElseThrow().payload();
        assertThat(payload.consents()).hasSize(3).allSatisfy(c -> assertThat(c.acceptedAt()).isEqualTo(w.clock.instant()));
    }

    @Test
    void passenger_loi_thi_dang_ky_tra_503_va_khong_tieu_thu_otp() {
        w.consentCatalog.failure = new DomainException(IdentityError.DEPENDENCY_UNAVAILABLE);
        requestOtp();
        String code = w.sender.lastCode;
        assertThatThrownBy(() -> w.auth.register(register(code, Wiring.requiredConsents())))
                .isInstanceOfSatisfying(DomainException.class,
                        e -> assertThat(e.error()).isEqualTo(IdentityError.DEPENDENCY_UNAVAILABLE));
        w.consentCatalog.failure = null;
        assertThat(w.auth.register(register(code, Wiring.requiredConsents())).newUser()).isTrue();
    }
}
