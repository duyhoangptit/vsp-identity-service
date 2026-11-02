package vn.hsr.ticket.identity.flow;

import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.assertThatThrownBy;
import static org.mockito.ArgumentMatchers.any;
import static org.mockito.ArgumentMatchers.anyBoolean;
import static org.mockito.ArgumentMatchers.anyString;
import static org.mockito.ArgumentMatchers.eq;
import static org.mockito.Mockito.mock;
import static org.mockito.Mockito.when;

import java.time.Duration;
import java.util.HashMap;
import java.util.List;
import java.util.Map;
import java.util.Optional;
import java.util.UUID;
import org.junit.jupiter.api.Test;
import vn.hsr.ticket.identity.auth.api.AuthResult;
import vn.hsr.ticket.identity.auth.api.PartnerLoginApi.CallbackCommand;
import vn.hsr.ticket.identity.auth.api.PartnerLoginApi.RegisterCommand;
import vn.hsr.ticket.identity.auth.api.RequestOtpCommand;
import vn.hsr.ticket.identity.auth.application.PartnerLoginService;
import vn.hsr.ticket.identity.auth.domain.PartnerFlowStorePort;
import vn.hsr.ticket.identity.federation.api.IdpConfigView;
import vn.hsr.ticket.identity.federation.api.OidcClientApi;
import vn.hsr.ticket.identity.federation.api.OidcClientApi.OidcIdentity;
import vn.hsr.ticket.identity.shared.kernel.DomainException;
import vn.hsr.ticket.identity.shared.kernel.IdentityError;
import vn.hsr.ticket.identity.shared.kernel.Topics;
import vn.hsr.ticket.identity.support.Fakes;
import vn.hsr.ticket.identity.support.Wiring;

class PartnerLoginTest {

    private static final String MOMO_ISS = "https://oidc.momo.test/";
    private static final String PHONE = "0912345678";

    private final Wiring w = new Wiring();
    private final OidcClientApi oidc = mock(OidcClientApi.class);
    private final MemoryStore store = new MemoryStore();
    private final PartnerLoginService partners = new PartnerLoginService(oidc, store, w.federation, w.accounts,
            w.sessions, w.tokens, w.tenants, w.policies, w.devices, new Fakes.CountingRateLimiter(), w.outbox, w.uow, w.clock,
            "https://ticket.test/partner/callback");

    PartnerLoginTest() {
        w.federation.partnerIdps.put("MOMO", new IdpConfigView("PARTNER_OIDC", "ticket-on-momo", "ref", MOMO_ISS,
                List.of("openid", "phone"), Map.of(), "MOMO"));
        when(oidc.authorizationUrl(any(), anyString(), anyString(), anyString(), anyString(), anyBoolean()))
                .thenAnswer(i -> "https://oidc.momo.test/authorize?state=" + i.getArgument(2));
    }

    private void partnerReturns(String subject, Map<String, Object> claims) {
        when(oidc.exchange(any(), eq("https://ticket.test/partner/callback"), anyString(), anyString(), anyString()))
                .thenReturn(new OidcIdentity(MOMO_ISS, subject, claims));
    }

    private static Map<String, Object> verifiedPhone(String phone) {
        return Map.of("phone_number", phone, "phone_number_verified", true);
    }

    private AuthResult login(String channel) {
        String url = partners.beginLogin("CUSTOMER", "momo");
        String state = url.substring(url.indexOf("state=") + 6);
        return partners.complete(new CallbackCommand("CUSTOMER", channel, "code-1", state, "web-1", "1.2.3.4",
                "req-1"));
    }

    private UUID registerByPhone() {
        w.auth.requestLoginOtp(new RequestOtpCommand("CUSTOMER", PHONE, "1.2.3.4"));
        return w.auth.register(new vn.hsr.ticket.identity.auth.api.RegisterCommand("CUSTOMER", PHONE,
                w.sender.lastCode, null, "APP", "dev-0", "1.2.3.4", "req-0", Wiring.requiredConsents(), null))
                .userId();
    }

    private static IdentityError code(Throwable t) {
        return ((DomainException) t).error();
    }

    @Test
    void kenh_chua_cau_hinh_bi_tu_choi() {
        assertThatThrownBy(() -> partners.beginLogin("CUSTOMER", "zalopay"))
                .satisfies(e -> assertThat(code(e)).isEqualTo(IdentityError.NOT_FOUND));
    }

    @Test
    void sdt_doi_tac_da_xac_thuc_khop_tai_khoan_co_san_va_phien_chi_co_booking_self() {
        UUID userId = registerByPhone();
        partnerReturns("momo-1", verifiedPhone("+84912345678"));

        AuthResult result = login("MOMO");

        assertThat(result.userId()).isEqualTo(userId);
        assertThat(result.deviceTrustToken()).isNull();
        assertThat(w.issuer.last.scope()).isEqualTo("booking:self");
        assertThat(w.issuer.last.channel()).isEqualTo("MOMO");
        assertThat(w.issuer.last.amr()).containsExactly("fed");
        assertThat(w.issuer.last.acr()).isEqualTo("1");

        // Refresh giữ nguyên phạm vi hạn chế.
        w.tokens.refresh(result.tokens().refreshToken());
        assertThat(w.issuer.last.scope()).isEqualTo("booking:self");
    }

    @Test
    void scope_phien_doi_tac_lay_theo_policy_cua_kenh() {
        w.policyRepository.yaml.put(1, "partnerChannels:\n  MOMO: { scopes: [booking:self, profile:read] }\n");
        registerByPhone();
        partnerReturns("momo-1", verifiedPhone("+84912345678"));

        login("MOMO");

        assertThat(w.issuer.last.scope()).isEqualTo("booking:self profile:read");
    }

    @Test
    void lan_sau_dang_nhap_theo_lien_ket_khong_theo_sdt() {
        UUID userId = registerByPhone();
        partnerReturns("momo-1", verifiedPhone("+84912345678"));
        login("MOMO");
        // Đối tác đổi SĐT của người dùng: vẫn là tài khoản đã liên kết.
        partnerReturns("momo-1", verifiedPhone("+84987654321"));

        assertThat(login("MOMO").userId()).isEqualTo(userId);
    }

    @Test
    void sdt_chua_co_tai_khoan_thi_can_dong_y_roi_dang_ky() {
        partnerReturns("momo-2", verifiedPhone("+84987654321"));
        String ticket = null;
        try {
            login("MOMO");
        } catch (DomainException e) {
            assertThat(e.error()).isEqualTo(IdentityError.CONSENT_REQUIRED);
            ticket = (String) e.extensions().get("partnerTicket");
        }
        assertThat(ticket).isNotBlank();
        String partnerTicket = ticket;

        assertThatThrownBy(() -> partners.register(new RegisterCommand("CUSTOMER", "MOMO", partnerTicket, List.of(),
                null, null, null))).satisfies(e -> assertThat(code(e)).isEqualTo(IdentityError.CONSENT_REQUIRED));
        AuthResult result = partners.register(new RegisterCommand("CUSTOMER", "MOMO", partnerTicket,
                Wiring.requiredConsents(), "web-1", "1.2.3.4", "req-2"));

        assertThat(result.newUser()).isTrue();
        assertThat(w.accounts.findByPhone("CUSTOMER", "0987654321")).get().extracting(a -> a.id())
                .isEqualTo(result.userId());
        assertThat(w.issuer.last.scope()).isEqualTo("booking:self");
        assertThat(w.outbox.count(Topics.USER_REGISTERED)).isOne();
        assertThatThrownBy(() -> partners.register(new RegisterCommand("CUSTOMER", "MOMO", partnerTicket,
                Wiring.requiredConsents(), null, null, null)))
                .satisfies(e -> assertThat(code(e)).isEqualTo(IdentityError.REGISTRATION_TICKET_INVALID));
    }

    @Test
    void doi_tac_khong_gui_sdt_da_xac_thuc_thi_tu_choi() {
        registerByPhone();
        partnerReturns("momo-3", Map.of("phone_number", "+84912345678", "phone_number_verified", false));
        assertThatThrownBy(() -> login("MOMO")).satisfies(e -> assertThat(code(e)).isEqualTo(IdentityError.FORBIDDEN));

        partnerReturns("momo-3", Map.of("name", "A"));
        assertThatThrownBy(() -> login("MOMO")).satisfies(e -> assertThat(code(e)).isEqualTo(IdentityError.FORBIDDEN));
    }

    @Test
    void state_cua_kenh_khac_hoac_dung_lai_bi_tu_choi() {
        registerByPhone();
        partnerReturns("momo-4", verifiedPhone("+84912345678"));
        String url = partners.beginLogin("CUSTOMER", "MOMO");
        String state = url.substring(url.indexOf("state=") + 6);

        assertThatThrownBy(() -> partners.complete(new CallbackCommand("CUSTOMER", "GPBANK", "c", state, null, null,
                null))).satisfies(e -> assertThat(code(e)).isEqualTo(IdentityError.UNAUTHENTICATED));
        // State đã bị tiêu thụ ở lần trên.
        assertThatThrownBy(() -> partners.complete(new CallbackCommand("CUSTOMER", "MOMO", "c", state, null, null,
                null))).satisfies(e -> assertThat(code(e)).isEqualTo(IdentityError.UNAUTHENTICATED));
    }

    @Test
    void tai_khoan_bi_vo_hieu_hoa_khong_dang_nhap_tu_doi_tac() {
        UUID userId = registerByPhone();
        w.accounts.disable(userId, "TEST", UUID.randomUUID());
        partnerReturns("momo-5", verifiedPhone("+84912345678"));

        assertThatThrownBy(() -> login("MOMO"))
                .satisfies(e -> assertThat(code(e)).isEqualTo(IdentityError.ACCOUNT_LOCKED));
    }

    static final class MemoryStore implements PartnerFlowStorePort {
        private final Map<String, PartnerState> states = new HashMap<>();
        private final Map<String, PartnerIdentity> tickets = new HashMap<>();

        public void putState(String state, PartnerState value, Duration ttl) {
            states.put(state, value);
        }

        public Optional<PartnerState> takeState(String state) {
            return Optional.ofNullable(states.remove(state));
        }

        public void putTicket(String ticket, PartnerIdentity identity, Duration ttl) {
            tickets.put(ticket, identity);
        }

        public Optional<PartnerIdentity> takeTicket(String ticket) {
            return Optional.ofNullable(tickets.remove(ticket));
        }
    }
}
