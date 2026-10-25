package vn.hsr.ticket.identity.flow;

import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.assertThatThrownBy;

import java.time.Duration;
import java.time.Instant;
import java.util.UUID;
import org.junit.jupiter.api.Test;
import vn.hsr.ticket.identity.account.api.ContactChangedPayload;
import vn.hsr.ticket.identity.account.api.ContactType;
import vn.hsr.ticket.identity.auth.api.RegisterCommand;
import vn.hsr.ticket.identity.auth.api.RequestOtpCommand;
import vn.hsr.ticket.identity.shared.kernel.DomainException;
import vn.hsr.ticket.identity.shared.kernel.IdentityError;
import vn.hsr.ticket.identity.shared.kernel.Topics;
import vn.hsr.ticket.identity.support.Wiring;

class IdentifierChangeTest {

    private static final String OLD_PHONE = "0912345678";
    private static final String NEW_PHONE = "0987654321";

    private final Wiring w = new Wiring();

    private UUID register(String phone) {
        w.auth.requestLoginOtp(new RequestOtpCommand("CUSTOMER", phone, "1.2.3.4"));
        UUID id = w.auth.register(new RegisterCommand("CUSTOMER", phone, w.sender.lastCode, null, "APP", "dev-1",
                "1.2.3.4", "req-1", Wiring.requiredConsents(), null)).userId();
        w.clock.advance(Duration.ofSeconds(61));
        return id;
    }

    private Instant justLoggedIn() {
        return w.clock.instant().minusSeconds(30);
    }

    private static IdentityError code(Throwable t) {
        return ((DomainException) t).error();
    }

    @Test
    void doi_so_dien_thoai_bang_otp_gui_toi_so_moi() {
        UUID userId = register(OLD_PHONE);

        w.identifierChange.requestOtp(userId, justLoggedIn(), ContactType.PHONE, NEW_PHONE);
        assertThat(w.sender.lastPhone).isEqualTo("+84987654321");
        assertThat(w.sender.lastChannels).containsExactly("ZALO", "SMS");
        w.identifierChange.change(userId, justLoggedIn(), ContactType.PHONE, NEW_PHONE, w.sender.lastCode);

        assertThat(w.accounts.findByPhone("CUSTOMER", NEW_PHONE)).get().extracting(a -> a.id()).isEqualTo(userId);
        assertThat(w.accounts.findByPhone("CUSTOMER", OLD_PHONE)).isEmpty();
        assertThat(w.accounts.contactsOf(userId, "passenger").phone()).isEqualTo("+84987654321");
        assertThat(w.outbox.messages).filteredOn(m -> m.topic().equals(Topics.CONTACT_CHANGED)).singleElement()
                .satisfies(m -> assertThat(m.payload())
                        .isEqualTo(new ContactChangedPayload(userId, "PHONE", w.clock.instant())));
    }

    @Test
    void them_email_lan_dau_chuan_hoa_chu_thuong() {
        UUID userId = register(OLD_PHONE);

        w.identifierChange.requestOtp(userId, justLoggedIn(), ContactType.EMAIL, "  Khach@Example.COM ");
        assertThat(w.sender.lastEmail).isEqualTo("khach@example.com");
        assertThat(w.sender.lastPhone).isNull();
        assertThat(w.sender.lastChannels).containsExactly("EMAIL");
        w.identifierChange.change(userId, justLoggedIn(), ContactType.EMAIL, "khach@example.com", w.sender.lastCode);

        var contacts = w.accounts.contactsOf(userId, "passenger");
        assertThat(contacts.email()).isEqualTo("khach@example.com");
        assertThat(contacts.phone()).isEqualTo("+84912345678");
        assertThat(w.outbox.messages).filteredOn(m -> m.topic().equals(Topics.CONTACT_CHANGED))
                .extracting(m -> ((ContactChangedPayload) m.payload()).identifierType()).containsExactly("EMAIL");
    }

    @Test
    void dang_nhap_qua_10_phut_phai_dang_nhap_lai_va_khong_gui_otp() {
        UUID userId = register(OLD_PHONE);
        int sentBefore = w.sender.sent;
        Instant stale = w.clock.instant().minus(Duration.ofMinutes(11));

        assertThatThrownBy(() -> w.identifierChange.requestOtp(userId, stale, ContactType.PHONE, NEW_PHONE))
                .satisfies(e -> assertThat(code(e)).isEqualTo(IdentityError.REAUTH_REQUIRED));
        assertThatThrownBy(() -> w.identifierChange.requestOtp(userId, null, ContactType.PHONE, NEW_PHONE))
                .satisfies(e -> assertThat(code(e)).isEqualTo(IdentityError.REAUTH_REQUIRED));
        assertThatThrownBy(() -> w.identifierChange.change(userId, stale, ContactType.PHONE, NEW_PHONE, "123456"))
                .satisfies(e -> assertThat(code(e)).isEqualTo(IdentityError.REAUTH_REQUIRED));
        assertThat(w.sender.sent).isEqualTo(sentBefore);
    }

    @Test
    void so_da_thuoc_tai_khoan_khac_hoac_trung_so_hien_tai_bi_tu_choi_truoc_khi_gui_otp() {
        UUID userId = register(OLD_PHONE);
        register(NEW_PHONE);
        int sentBefore = w.sender.sent;

        assertThatThrownBy(() -> w.identifierChange.requestOtp(userId, justLoggedIn(), ContactType.PHONE, NEW_PHONE))
                .satisfies(e -> assertThat(code(e)).isEqualTo(IdentityError.IDENTIFIER_EXISTS));
        assertThatThrownBy(() -> w.identifierChange.requestOtp(userId, justLoggedIn(), ContactType.PHONE, OLD_PHONE))
                .satisfies(e -> assertThat(code(e)).isEqualTo(IdentityError.VALIDATION_FAILED));
        assertThat(w.sender.sent).isEqualTo(sentBefore);
    }

    @Test
    void otp_chi_dung_cho_dung_gia_tri_da_xin() {
        UUID userId = register(OLD_PHONE);
        w.identifierChange.requestOtp(userId, justLoggedIn(), ContactType.PHONE, NEW_PHONE);

        assertThatThrownBy(() -> w.identifierChange.change(userId, justLoggedIn(), ContactType.PHONE, "0901112223",
                w.sender.lastCode)).satisfies(e -> assertThat(code(e)).isEqualTo(IdentityError.OTP_INVALID));
        assertThat(w.accounts.findByPhone("CUSTOMER", OLD_PHONE)).isPresent();
        assertThat(w.outbox.count(Topics.CONTACT_CHANGED)).isZero();
    }

    @Test
    void tai_khoan_khac_vua_lay_so_thi_buoc_xac_nhan_bao_ton_tai() {
        UUID userId = register(OLD_PHONE);
        w.identifierChange.requestOtp(userId, justLoggedIn(), ContactType.PHONE, NEW_PHONE);
        String code = w.sender.lastCode;
        w.clock.advance(Duration.ofSeconds(61));
        register(NEW_PHONE);

        assertThatThrownBy(() -> w.identifierChange.change(userId, w.clock.instant(), ContactType.PHONE, NEW_PHONE,
                code)).satisfies(e -> assertThat(code(e)).isEqualTo(IdentityError.IDENTIFIER_EXISTS));
        assertThat(w.accounts.findByPhone("CUSTOMER", OLD_PHONE)).get().extracting(a -> a.id()).isEqualTo(userId);
    }

    @Test
    void nhan_vien_khong_tu_doi_dinh_danh() {
        UUID staff = w.accounts.createFederatedAccount("STAFF").id();

        assertThatThrownBy(() -> w.identifierChange.requestOtp(staff, justLoggedIn(), ContactType.EMAIL,
                "nv@hsr.vn")).satisfies(e -> assertThat(code(e)).isEqualTo(IdentityError.FORBIDDEN));
    }

    @Test
    void gioi_han_so_lan_xin_otp_moi_gio() {
        UUID userId = register(OLD_PHONE);
        for (int i = 0; i < 5; i++) {
            w.identifierChange.requestOtp(userId, w.clock.instant(), ContactType.EMAIL, "a" + i + "@example.com");
        }

        assertThatThrownBy(() -> w.identifierChange.requestOtp(userId, w.clock.instant(), ContactType.EMAIL,
                "z@example.com")).satisfies(e -> assertThat(code(e)).isEqualTo(IdentityError.RATE_LIMITED));
    }

    @Test
    void email_sai_dinh_dang_bi_tu_choi() {
        UUID userId = register(OLD_PHONE);

        assertThatThrownBy(() -> w.identifierChange.requestOtp(userId, justLoggedIn(), ContactType.EMAIL,
                "khong-phai-email")).satisfies(e -> assertThat(code(e)).isEqualTo(IdentityError.VALIDATION_FAILED));
    }
}
