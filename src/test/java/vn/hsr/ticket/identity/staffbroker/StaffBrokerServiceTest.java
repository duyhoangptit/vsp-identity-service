package vn.hsr.ticket.identity.staffbroker;

import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.assertThatThrownBy;
import static org.mockito.ArgumentMatchers.any;
import static org.mockito.Mockito.mock;
import static org.mockito.Mockito.never;
import static org.mockito.Mockito.verify;
import static org.mockito.Mockito.when;

import java.time.Duration;
import java.util.ArrayList;
import java.util.HashMap;
import java.util.List;
import java.util.Map;
import java.util.Optional;
import java.util.Set;
import java.util.UUID;
import org.junit.jupiter.api.Test;
import vn.hsr.ticket.identity.federation.api.FederationApi;
import vn.hsr.ticket.identity.federation.api.IdpConfigView;
import vn.hsr.ticket.identity.policy.application.TenantQueryService;
import vn.hsr.ticket.identity.rbac.api.RbacApi;
import vn.hsr.ticket.identity.shared.kernel.DomainException;
import vn.hsr.ticket.identity.shared.kernel.IdentityError;
import vn.hsr.ticket.identity.shared.kernel.Topics;
import vn.hsr.ticket.identity.staffbroker.application.StaffBrokerService;
import vn.hsr.ticket.identity.staffbroker.domain.GroupRoleMappingRepository;
import vn.hsr.ticket.identity.staffbroker.domain.LogoutSubject;
import vn.hsr.ticket.identity.staffbroker.domain.OidcClientPort;
import vn.hsr.ticket.identity.staffbroker.domain.SsoState;
import vn.hsr.ticket.identity.staffbroker.domain.SsoStorePort;
import vn.hsr.ticket.identity.staffbroker.domain.StaffIdentity;
import vn.hsr.ticket.identity.staffbroker.domain.StaffProfile;
import vn.hsr.ticket.identity.staffbroker.domain.StaffProfileRepository;
import vn.hsr.ticket.identity.support.Fakes;
import vn.hsr.ticket.identity.support.Wiring;

class StaffBrokerServiceTest {

    private static final String TENANT = "CUSTOMER"; // tenant duy nhất của Fakes; service không phụ thuộc loại realm
    private static final String ISSUER = "https://sso.test/application/o/ticket/";

    private final Wiring w = new Wiring();
    private final Map<String, UUID> links = new HashMap<>();
    private final List<StaffProfile> profiles = new ArrayList<>();
    private final Map<String, UUID> codes = new HashMap<>();
    private final Map<String, SsoState> states = new HashMap<>();
    private final RbacApi rbac = mock(RbacApi.class);
    private StaffIdentity identity = new StaffIdentity(ISSUER, "sub-1", "Nguyễn Văn A", "NV001", "OPS",
            List.of("ops-view"), List.of("pwd", "mfa"));
    private boolean hasIdp = true;
    private LogoutSubject logoutSubject = new LogoutSubject(ISSUER, "sub-1");
    private final StaffBrokerService broker;

    StaffBrokerServiceTest() {
        FederationApi federation = new FederationApi() {
            public Optional<IdpConfigView> idpConfig(String t, String p) {
                return hasIdp ? Optional.of(new IdpConfigView(p, "client", "ref", ISSUER, List.of(), Map.of()))
                        : Optional.empty();
            }

            public Optional<UUID> findUser(String t, String p, String i, String s) {
                return Optional.ofNullable(links.get(i + "|" + s));
            }

            public void link(String t, UUID u, String p, String i, String s) {
                links.put(i + "|" + s, u);
            }

            public void recordLogin(String t, String p, String i, String s) {
            }

            public void unlinkAll(UUID u) {
                links.values().removeIf(u::equals);
            }
        };
        OidcClientPort oidc = new OidcClientPort() {
            public String authorizationUrl(IdpConfigView idp, String redirectUri, String state, String nonce, String ch) {
                return "https://sso.test/authorize?state=" + state + "&nonce=" + nonce + "&cc=" + ch;
            }

            public StaffIdentity exchange(IdpConfigView idp, String r, String code, String verifier, String nonce) {
                return identity;
            }

            public LogoutSubject verifyLogoutToken(IdpConfigView idp, String token) {
                return logoutSubject;
            }
        };
        SsoStorePort store = new SsoStorePort() {
            public void putState(String s, SsoState v, Duration ttl) {
                states.put(s, v);
            }

            public Optional<SsoState> takeState(String s) {
                return Optional.ofNullable(states.remove(s));
            }

            public void putCode(String c, UUID sid, Duration ttl) {
                codes.put(c, sid);
            }

            public Optional<UUID> takeCode(String c) {
                return Optional.ofNullable(codes.remove(c));
            }
        };
        StaffProfileRepository profileRepo = profiles::add;
        GroupRoleMappingRepository mappings = (tenantId, groups) -> groups.contains("ops-view")
                ? Set.of("OPS_VIEWER") : Set.of();
        when(rbac.activeRoleCodes(any())).thenReturn(Set.of());
        var tenants = new TenantQueryService(new Fakes.MemoryTenantRepository(), w.clock, Duration.ofSeconds(60));
        broker = new StaffBrokerService(TENANT, "https://id.test/callback", federation, w.accounts, rbac, w.sessions,
                w.tokens, tenants, oidc, store, profileRepo, mappings, new Fakes.HmacCipher(), w.outbox, w.uow,
                w.clock);
    }

    private String begin() {
        String url = broker.beginLogin("BO");
        return url.substring(url.indexOf("state=") + 6, url.indexOf("&nonce"));
    }

    private static IdentityError code(Throwable t) {
        return ((DomainException) t).error();
    }

    @Test
    void dang_nhap_lan_dau_tao_tai_khoan_ho_so_vai_tro_va_phien_8_gio() {
        String ssoCode = broker.completeLogin("c", begin());

        UUID userId = links.get(ISSUER + "|sub-1");
        assertThat(userId).isNotNull();
        assertThat(w.accounts.findById(userId)).isPresent();
        assertThat(profiles).singleElement().satisfies(p -> {
            assertThat(p.userId()).isEqualTo(userId);
            assertThat(p.employeeCode()).isEqualTo("NV001");
            assertThat(p.displayNameSearch()).isEqualTo("nguyen van a");
        });
        verify(rbac).assign(org.mockito.ArgumentMatchers.argThat(c ->
                c.userId().equals(userId) && c.roleCode().equals("OPS_VIEWER") && c.scope().isEmpty()));
        var session = w.sessions.listActive(userId).get(0);
        assertThat(session.authMethods()).containsExactly("fed", "mfa");
        assertThat(session.channel()).isEqualTo("BO");
        assertThat(Duration.between(session.createdAt(), session.expiresAt())).isEqualTo(Duration.ofHours(8));
        assertThat(w.outbox.count(Topics.LOGIN_SUCCEEDED)).isEqualTo(1);
        assertThat(w.outbox.count(Topics.USER_REGISTERED)).isZero();
        assertThat(ssoCode).isNotBlank();
    }

    @Test
    void ma_mot_lan_doi_duoc_token_dung_mot_lan() {
        String ssoCode = broker.completeLogin("c", begin());

        assertThat(broker.exchange(ssoCode).accessToken()).isNotBlank();
        assertThatThrownBy(() -> broker.exchange(ssoCode))
                .satisfies(e -> assertThat(code(e)).isEqualTo(IdentityError.UNAUTHENTICATED));
    }

    @Test
    void state_dung_lai_hoac_la_bi_tu_choi() {
        String state = begin();
        broker.completeLogin("c", state);

        assertThatThrownBy(() -> broker.completeLogin("c", state))
                .satisfies(e -> assertThat(code(e)).isEqualTo(IdentityError.UNAUTHENTICATED));
        assertThatThrownBy(() -> broker.completeLogin("c", "state-la"))
                .satisfies(e -> assertThat(code(e)).isEqualTo(IdentityError.UNAUTHENTICATED));
    }

    @Test
    void idp_khong_xac_nhan_mfa_bi_tu_choi_va_khong_tao_tai_khoan() {
        identity = new StaffIdentity(ISSUER, "sub-1", "A", null, null, List.of(), List.of("pwd"));

        assertThatThrownBy(() -> broker.completeLogin("c", begin()))
                .satisfies(e -> assertThat(code(e)).isEqualTo(IdentityError.FORBIDDEN));
        assertThat(links).isEmpty();
        assertThat(profiles).isEmpty();
    }

    @Test
    void dang_nhap_lai_dung_tai_khoan_cu_va_khong_cap_lai_vai_tro_da_co() {
        broker.completeLogin("c", begin());
        when(rbac.activeRoleCodes(any())).thenReturn(Set.of("OPS_VIEWER"));

        broker.completeLogin("c", begin());

        assertThat(links).hasSize(1);
        verify(rbac, org.mockito.Mockito.times(1)).assign(any());
        assertThat(w.sessions.listActive(links.get(ISSUER + "|sub-1"))).hasSize(2);
    }

    @Test
    void tai_khoan_bi_vo_hieu_hoa_khong_dang_nhap_duoc() {
        broker.completeLogin("c", begin());
        UUID userId = links.get(ISSUER + "|sub-1");
        w.accounts.disable(userId, "NGHI_VIEC", UUID.randomUUID());

        assertThatThrownBy(() -> broker.completeLogin("c", begin()))
                .satisfies(e -> assertThat(code(e)).isEqualTo(IdentityError.ACCOUNT_LOCKED));
        assertThat(w.sessions.listActive(userId)).isEmpty();
    }

    @Test
    void khong_co_group_thi_khong_goi_cap_vai_tro() {
        identity = new StaffIdentity(ISSUER, "sub-2", "B", null, null, List.of(), List.of("mfa"));

        broker.completeLogin("c", begin());

        verify(rbac, never()).assign(any());
    }

    @Test
    void back_channel_logout_thu_hoi_moi_phien_va_bo_qua_nguoi_la() {
        broker.completeLogin("c", begin());
        UUID userId = links.get(ISSUER + "|sub-1");
        assertThat(w.sessions.listActive(userId)).hasSize(1);

        broker.backchannelLogout("token");
        assertThat(w.sessions.listActive(userId)).isEmpty();

        logoutSubject = new LogoutSubject(ISSUER, "khong-co");
        broker.backchannelLogout("token");
    }

    @Test
    void chua_cau_hinh_idp_tra_503_va_kenh_la_bi_tu_choi() {
        assertThatThrownBy(() -> broker.beginLogin("WEB"))
                .satisfies(e -> assertThat(code(e)).isEqualTo(IdentityError.VALIDATION_FAILED));
        hasIdp = false;
        assertThatThrownBy(() -> broker.beginLogin("BO"))
                .satisfies(e -> assertThat(code(e)).isEqualTo(IdentityError.DEPENDENCY_UNAVAILABLE));
    }
}
