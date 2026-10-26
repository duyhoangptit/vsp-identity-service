package vn.hsr.ticket.identity.flow;

import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.assertThatThrownBy;

import java.time.Duration;
import java.util.HashMap;
import java.util.List;
import java.util.Map;
import java.util.Optional;
import java.util.UUID;
import org.junit.jupiter.api.Test;
import vn.hsr.ticket.identity.auth.api.AuthResult;
import vn.hsr.ticket.identity.auth.api.RegisterCommand;
import vn.hsr.ticket.identity.auth.api.RequestOtpCommand;
import vn.hsr.ticket.identity.auth.api.SocialLoginApi.CompleteCommand;
import vn.hsr.ticket.identity.auth.api.SocialLoginApi.ExchangeCommand;
import vn.hsr.ticket.identity.auth.application.SocialLoginService;
import vn.hsr.ticket.identity.auth.domain.SocialFlowStorePort;
import vn.hsr.ticket.identity.auth.domain.SocialIdentity;
import vn.hsr.ticket.identity.policy.application.TenantQueryService;
import vn.hsr.ticket.identity.shared.kernel.DomainException;
import vn.hsr.ticket.identity.shared.kernel.IdentityError;
import vn.hsr.ticket.identity.shared.kernel.Topics;
import vn.hsr.ticket.identity.support.Fakes;
import vn.hsr.ticket.identity.support.Wiring;

class SocialLoginTest {

    private static final String PHONE = "0912345678";
    private static final String GOOGLE_ISS = "https://accounts.google.com";

    private final Wiring w = new Wiring();
    private final MemoryStore store = new MemoryStore();
    /** id_token giả: chuỗi "subject" được coi là hợp lệ và mang danh tính đó. */
    private final SocialLoginService social = new SocialLoginService(
            (provider, idToken, nonce) -> {
                if (idToken.startsWith("bad")) {
                    throw new DomainException(IdentityError.INVALID_CREDENTIALS);
                }
                return new SocialIdentity(provider, GOOGLE_ISS, idToken, "khach@gmail.com", true);
            },
            store, w.accounts, w.federation, w.otp, w.sessions, w.tokens,
            new TenantQueryService(new Fakes.MemoryTenantRepository(), w.clock, Duration.ofSeconds(60)), w.devices,
            new Fakes.CountingRateLimiter(), w.outbox, w.uow, w.clock);

    private AuthResult exchange(String subject) {
        String nonce = social.issueNonce().nonce();
        return social.exchange(new ExchangeCommand("CUSTOMER", "google", subject, nonce, "APP", "dev-1", "1.2.3.4",
                "req-1"));
    }

    /** Lần đầu: nhận vé liên kết từ lỗi IDN-4043. */
    private String ticketFor(String subject) {
        try {
            exchange(subject);
        } catch (DomainException e) {
            assertThat(e.error()).isEqualTo(IdentityError.SOCIAL_LINK_REQUIRED);
            assertThat(e.extensions()).containsEntry("socialTicketExpiresIn", 600L);
            return (String) e.extensions().get("socialTicket");
        }
        throw new AssertionError("phải yêu cầu liên kết");
    }

    private String otpFor(String phone) {
        w.clock.advance(Duration.ofSeconds(61));
        w.auth.requestLoginOtp(new RequestOtpCommand("CUSTOMER", phone, "1.2.3.4"));
        return w.sender.lastCode;
    }

    private AuthResult complete(String ticket, String phone, String otp,
                                List<vn.hsr.ticket.identity.account.api.ConsentAcceptance> consents) {
        return social.complete(new CompleteCommand("CUSTOMER", ticket, phone, otp, consents, "APP", "dev-1",
                "1.2.3.4", "req-2"));
    }

    private UUID registerByPhone() {
        w.auth.requestLoginOtp(new RequestOtpCommand("CUSTOMER", PHONE, "1.2.3.4"));
        return w.auth.register(new RegisterCommand("CUSTOMER", PHONE, w.sender.lastCode, null, "APP", "dev-0",
                "1.2.3.4", "req-0", Wiring.requiredConsents(), null)).userId();
    }

    private static IdentityError code(Throwable t) {
        return ((DomainException) t).error();
    }

    @Test
    void nonce_phai_do_server_cap_va_chi_dung_mot_lan() {
        assertThatThrownBy(() -> social.exchange(new ExchangeCommand("CUSTOMER", "GOOGLE", "sub-1", "tu-che", "APP",
                null, null, null))).satisfies(e -> assertThat(code(e)).isEqualTo(IdentityError.CHALLENGE_EXPIRED));

        String nonce = social.issueNonce().nonce();
        assertThatThrownBy(() -> social.exchange(new ExchangeCommand("CUSTOMER", "GOOGLE", "bad-token", nonce, "APP",
                null, null, null))).satisfies(e -> assertThat(code(e)).isEqualTo(IdentityError.INVALID_CREDENTIALS));
        // Nonce đã bị tiêu thụ ở lần trên.
        assertThatThrownBy(() -> social.exchange(new ExchangeCommand("CUSTOMER", "GOOGLE", "sub-1", nonce, "APP",
                null, null, null))).satisfies(e -> assertThat(code(e)).isEqualTo(IdentityError.CHALLENGE_EXPIRED));
    }

    @Test
    void provider_la_bi_tu_choi() {
        String nonce = social.issueNonce().nonce();
        assertThatThrownBy(() -> social.exchange(new ExchangeCommand("CUSTOMER", "facebook", "sub-1", nonce, "APP",
                null, null, null))).satisfies(e -> assertThat(code(e)).isEqualTo(IdentityError.VALIDATION_FAILED));
    }

    @Test
    void lan_dau_so_da_co_tai_khoan_thi_lien_ket_bang_otp_va_lan_sau_dang_nhap_thang() {
        UUID userId = registerByPhone();
        String ticket = ticketFor("sub-1");

        AuthResult first = complete(ticket, PHONE, otpFor(PHONE), null);

        assertThat(first.userId()).isEqualTo(userId);
        assertThat(first.newUser()).isFalse();
        assertThat(first.deviceTrustToken()).isNotBlank();
        assertThat(w.sessions.listActive(userId)).anySatisfy(s -> {
            assertThat(s.authMethods()).containsExactly("fed", "otp");
            assertThat(s.authLevel()).isEqualTo(2);
        });

        AuthResult again = exchange("sub-1");
        assertThat(again.userId()).isEqualTo(userId);
        assertThat(again.deviceTrustToken()).isNull();
        assertThat(w.issuer.last.amr()).containsExactly("fed");
        assertThat(w.issuer.last.acr()).isEqualTo("1");
    }

    @Test
    void lan_dau_so_chua_co_tai_khoan_thi_dang_ky_moi_kem_consent() {
        String ticket = ticketFor("sub-2");

        AuthResult result = complete(ticket, PHONE, otpFor(PHONE), Wiring.requiredConsents());

        assertThat(result.newUser()).isTrue();
        assertThat(w.accounts.findByPhone("CUSTOMER", PHONE)).get().extracting(a -> a.id())
                .isEqualTo(result.userId());
        assertThat(w.outbox.count(Topics.USER_REGISTERED)).isOne();
        assertThat(exchange("sub-2").userId()).isEqualTo(result.userId());
    }

    @Test
    void dang_ky_moi_thieu_consent_hoac_sai_otp_khong_mat_ve_va_khong_mat_otp() {
        String ticket = ticketFor("sub-3");
        String otp = otpFor(PHONE);

        assertThatThrownBy(() -> complete(ticket, PHONE, otp, List.of()))
                .satisfies(e -> assertThat(code(e)).isEqualTo(IdentityError.CONSENT_REQUIRED));
        assertThatThrownBy(() -> complete(ticket, PHONE, "000000".equals(otp) ? "111111" : "000000",
                Wiring.requiredConsents()))
                .satisfies(e -> assertThat(code(e)).isEqualTo(IdentityError.OTP_INVALID));

        assertThat(complete(ticket, PHONE, otp, Wiring.requiredConsents()).newUser()).isTrue();
    }

    @Test
    void ve_lien_ket_chi_dung_mot_lan() {
        registerByPhone();
        String ticket = ticketFor("sub-4");
        complete(ticket, PHONE, otpFor(PHONE), null);

        assertThatThrownBy(() -> complete(ticket, PHONE, otpFor(PHONE), null))
                .satisfies(e -> assertThat(code(e)).isEqualTo(IdentityError.REGISTRATION_TICKET_INVALID));
    }

    @Test
    void tai_khoan_da_lien_ket_google_khac_thi_khong_lien_ket_them() {
        registerByPhone();
        complete(ticketFor("sub-5"), PHONE, otpFor(PHONE), null);
        String other = ticketFor("sub-6");

        assertThatThrownBy(() -> complete(other, PHONE, otpFor(PHONE), null))
                .satisfies(e -> assertThat(code(e)).isEqualTo(IdentityError.IDENTIFIER_EXISTS));
    }

    @Test
    void tai_khoan_bi_vo_hieu_hoa_khong_dang_nhap_bang_mang_xa_hoi() {
        UUID userId = registerByPhone();
        complete(ticketFor("sub-7"), PHONE, otpFor(PHONE), null);
        w.accounts.disable(userId, "TEST", UUID.randomUUID());

        assertThatThrownBy(() -> exchange("sub-7"))
                .satisfies(e -> assertThat(code(e)).isEqualTo(IdentityError.ACCOUNT_LOCKED));
    }

    static final class MemoryStore implements SocialFlowStorePort {
        private final Map<String, Boolean> nonces = new HashMap<>();
        private final Map<String, SocialIdentity> tickets = new HashMap<>();

        public void putNonce(String nonce, Duration ttl) {
            nonces.put(nonce, true);
        }

        public boolean takeNonce(String nonce) {
            return nonces.remove(nonce) != null;
        }

        public void putTicket(String ticket, SocialIdentity identity, Duration ttl) {
            tickets.put(ticket, identity);
        }

        public Optional<SocialIdentity> peekTicket(String ticket) {
            return Optional.ofNullable(tickets.get(ticket));
        }

        public Optional<SocialIdentity> takeTicket(String ticket) {
            return Optional.ofNullable(tickets.remove(ticket));
        }
    }
}
