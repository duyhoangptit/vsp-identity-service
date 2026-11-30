package com.vsp.identity.staffbroker;

import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.assertThatThrownBy;
import static org.mockito.ArgumentMatchers.any;
import static org.mockito.Mockito.mock;
import static org.mockito.Mockito.never;
import static org.mockito.Mockito.verify;
import static org.mockito.Mockito.when;

import java.time.Duration;
import java.time.Instant;
import java.util.ArrayList;
import java.util.HashMap;
import java.util.List;
import java.util.Map;
import java.util.Optional;
import java.util.Set;
import java.util.UUID;
import org.junit.jupiter.api.Test;
import com.vsp.identity.federation.api.FederationApi;
import com.vsp.identity.federation.api.IdpConfigView;
import com.vsp.identity.rbac.api.RbacApi;
import com.vsp.identity.shared.kernel.DomainException;
import com.vsp.identity.shared.kernel.IdentityError;
import com.vsp.identity.shared.kernel.Topics;
import com.vsp.identity.staffbroker.application.StaffBrokerService;
import com.vsp.identity.staffbroker.domain.GroupRoleMappingRepository;
import com.vsp.identity.staffbroker.domain.LogoutSubject;
import com.vsp.identity.staffbroker.domain.OidcClientPort;
import com.vsp.identity.staffbroker.domain.SsoState;
import com.vsp.identity.staffbroker.domain.SsoStorePort;
import com.vsp.identity.staffbroker.domain.StaffIdentity;
import com.vsp.identity.staffbroker.domain.StaffProfile;
import com.vsp.identity.staffbroker.api.StaffDirectoryApi;
import com.vsp.identity.staffbroker.api.UserProvisionedPayload;
import com.vsp.identity.staffbroker.application.StaffDirectoryService;
import com.vsp.identity.staffbroker.domain.StaffProfileRepository;
import com.vsp.identity.support.Fakes;
import com.vsp.identity.support.Wiring;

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
    private final StaffDirectoryService directory;
    private final UUID admin = UUID.randomUUID();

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

            public boolean isLinked(UUID u, String p) {
                return links.containsValue(u);
            }

            public List<String> providersOf(UUID u) {
                return links.containsValue(u) ? List.of("AUTHENTIK") : List.of();
            }

            public Optional<IdpConfigView> partnerIdpConfig(String t, String c) {
                return Optional.empty();
            }

            public List<com.vsp.identity.federation.api.FederatedLinkView> listLinks(String t, String p) {
                return links.entrySet().stream().map(e -> new com.vsp.identity.federation.api.FederatedLinkView(
                        e.getValue(), e.getKey().substring(0, e.getKey().indexOf('|')),
                        e.getKey().substring(e.getKey().indexOf('|') + 1))).toList();
            }
        };
        OidcClientPort oidc = new OidcClientPort() {
            public String authorizationUrl(IdpConfigView idp, String redirectUri, String state, String nonce, String ch,
                                           boolean force) {
                return "https://sso.test/authorize?state=" + state + "&nonce=" + nonce + "&cc=" + ch
                        + (force ? "&prompt=login" : "");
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
        StaffProfileRepository profileRepo = new Fakes.MemoryStaffProfiles(profiles);
        GroupRoleMappingRepository mappings = (tenantId, groups) -> groups.contains("ops-view")
                ? Set.of("OPS_VIEWER") : Set.of();
        broker = new StaffBrokerService(TENANT, "https://id.test/callback", federation, w.accounts, rbac, w.sessions,
                w.tokens, w.tenants, w.policies, oidc, store, profileRepo, mappings, new Fakes.HmacCipher(), w.outbox, w.uow,
                w.clock);
        directory = new StaffDirectoryService(TENANT, profileRepo, w.accounts, rbac, federation, new Fakes.HmacCipher(),
                new Fakes.MemoryStaffRefs(), w.outbox, w.uow, w.clock);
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
        verify(rbac).syncGroupRoles(TENANT, userId, Set.of("OPS_VIEWER"));
        verify(rbac).activatePendingMfa(userId);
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
    void dang_nhap_lai_dung_tai_khoan_cu_va_dong_bo_vai_tro_group_moi_lan() {
        broker.completeLogin("c", begin());

        broker.completeLogin("c", begin());

        assertThat(links).hasSize(1);
        verify(rbac, org.mockito.Mockito.times(2)).syncGroupRoles(TENANT, links.get(ISSUER + "|sub-1"),
                Set.of("OPS_VIEWER"));
        verify(rbac, never()).assign(any());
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
    void roi_group_thi_dong_bo_voi_tap_rong_de_thu_hoi_vai_tro_group() {
        broker.completeLogin("c", begin());
        UUID userId = links.get(ISSUER + "|sub-1");
        identity = new StaffIdentity(ISSUER, "sub-1", "A", null, null, List.of(), List.of("mfa"));

        broker.completeLogin("c", begin());

        verify(rbac).syncGroupRoles(TENANT, userId, Set.of());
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

    // ---- tạo trước (pre-provision) và gắn ở lần SSO đầu

    private UUID provision(String code, String name) {
        return directory.provision(new StaffDirectoryApi.ProvisionStaffCommand(code, name, "OPS", admin));
    }

    @Test
    void tao_truoc_nhan_vien_pending_chua_gan_sso_va_phat_su_kien() {
        UUID userId = provision("nv001", "Nguyễn Văn A");

        assertThat(w.accounts.findById(userId)).get().satisfies(a -> {
            assertThat(a.status()).isEqualTo("PENDING");
            assertThat(a.active()).isFalse();
        });
        assertThat(profiles).singleElement().satisfies(p -> {
            assertThat(p.employeeCode()).isEqualTo("NV001");
            assertThat(p.displayNameSearch()).isEqualTo("nguyen van a");
        });
        assertThat(w.outbox.messages).filteredOn(m -> m.topic().equals(Topics.USER_PROVISIONED)).singleElement()
                .satisfies(m -> assertThat(m.payload())
                        .isEqualTo(new UserProvisionedPayload(userId, admin, w.clock.instant())));
    }

    @Test
    void tao_truoc_trung_ma_hoac_sai_du_lieu_bi_tu_choi() {
        provision("NV001", "A");

        assertThatThrownBy(() -> provision(" nv001 ", "B"))
                .satisfies(e -> assertThat(code(e)).isEqualTo(IdentityError.IDENTIFIER_EXISTS));
        assertThatThrownBy(() -> provision("ma co dau cach", "B"))
                .satisfies(e -> assertThat(code(e)).isEqualTo(IdentityError.VALIDATION_FAILED));
        assertThatThrownBy(() -> provision("NV002", "  "))
                .satisfies(e -> assertThat(code(e)).isEqualTo(IdentityError.VALIDATION_FAILED));
        assertThat(profiles).hasSize(1);
    }

    @Test
    void sso_lan_dau_cung_ma_nhan_vien_gan_vao_tai_khoan_tao_truoc_va_kich_hoat() {
        UUID provisioned = provision("NV001", "Nguyễn Văn A");

        broker.completeLogin("c", begin());

        assertThat(links.get(ISSUER + "|sub-1")).isEqualTo(provisioned);
        assertThat(w.accounts.findById(provisioned)).get().satisfies(a -> assertThat(a.active()).isTrue());
        assertThat(profiles).singleElement().satisfies(p -> assertThat(p.userId()).isEqualTo(provisioned));
        verify(rbac).activatePendingMfa(provisioned);
        assertThat(w.sessions.listActive(provisioned)).hasSize(1);
    }

    @Test
    void policy_tat_jit_thi_chi_nhan_vien_tao_truoc_moi_dang_nhap_duoc() {
        w.policyRepository.put(1, "sso:\n  jitProvision: false\n");
        identity = new StaffIdentity(ISSUER, "sub-2", "B", "NV002", null, List.of(), List.of("mfa"));

        assertThatThrownBy(() -> broker.completeLogin("c", begin()))
                .satisfies(e -> assertThat(code(e)).isEqualTo(IdentityError.FORBIDDEN));
        assertThat(links).isEmpty();

        UUID provisioned = provision("NV002", "B");
        broker.completeLogin("c", begin());
        assertThat(links.get(ISSUER + "|sub-2")).isEqualTo(provisioned);
    }

    @Test
    void policy_quyet_dinh_amr_bat_buoc_va_thoi_han_phien() {
        w.policyRepository.put(1, "sso:\n  requireAmr: [mfa, hwk]\nsession:\n  absoluteTtl: 4h\n");

        assertThatThrownBy(() -> broker.completeLogin("c", begin()))
                .satisfies(e -> assertThat(code(e)).isEqualTo(IdentityError.FORBIDDEN));

        identity = new StaffIdentity(ISSUER, "sub-1", "A", "NV001", null, List.of(), List.of("mfa", "hwk"));
        broker.completeLogin("c", begin());
        var session = w.sessions.listActive(links.get(ISSUER + "|sub-1")).get(0);
        assertThat(Duration.between(session.createdAt(), session.expiresAt())).isEqualTo(Duration.ofHours(4));
    }

    @Test
    void ma_nhan_vien_da_gan_voi_tai_khoan_sso_khac_thi_tu_choi_khong_gop() {
        broker.completeLogin("c", begin());
        UUID first = links.get(ISSUER + "|sub-1");
        // Danh tính IdP mới (vd tài khoản authentik tạo lại) mang cùng mã nhân viên.
        identity = new StaffIdentity(ISSUER, "sub-9", "Nguyễn Văn A", "NV001", "OPS", List.of(), List.of("mfa"));

        assertThatThrownBy(() -> broker.completeLogin("c", begin()))
                .satisfies(e -> assertThat(code(e)).isEqualTo(IdentityError.FORBIDDEN));
        assertThat(links).containsOnlyKeys(ISSUER + "|sub-1");
        assertThat(w.sessions.listActive(first)).hasSize(1);
    }

    @Test
    void tim_nhan_vien_theo_ten_khong_dau_hoac_ma_va_phan_trang() {
        provision("NV001", "Nguyễn Văn An");
        provision("NV002", "Trần Thị Bình");
        provision("NV003", "Lê Văn Cường");
        when(rbac.activeRoleCodes(any())).thenReturn(Set.of("OPS_STAFF"));

        var byName = directory.search("van", 0, 20);
        assertThat(byName.total()).isEqualTo(2);
        assertThat(byName.items()).extracting(StaffDirectoryApi.StaffSummary::displayName)
                .containsExactly("Lê Văn Cường", "Nguyễn Văn An");
        assertThat(byName.items().get(0)).satisfies(s -> {
            assertThat(s.status()).isEqualTo("PENDING");
            assertThat(s.roles()).containsExactly("OPS_STAFF");
            assertThat(s.ssoLinked()).isFalse();
        });

        assertThat(directory.search("nv002", 0, 20).items()).extracting(StaffDirectoryApi.StaffSummary::employeeCode)
                .containsExactly("NV002");
        var page = directory.search(null, 1, 2);
        assertThat(page.total()).isEqualTo(3);
        assertThat(page.items()).hasSize(1);
        assertThatThrownBy(() -> directory.search(null, 0, 101))
                .satisfies(e -> assertThat(code(e)).isEqualTo(IdentityError.VALIDATION_FAILED));
    }

    // ---- step-up USER_ADMIN

    private static String stateOf(String url) {
        return url.substring(url.indexOf("state=") + 6, url.indexOf("&nonce"));
    }

    private com.vsp.identity.session.api.SessionView loggedIn() {
        broker.completeLogin("c", begin());
        return w.sessions.listActive(links.get(ISSUER + "|sub-1")).get(0);
    }

    private StaffIdentity reauthenticatedAt(String subject, Instant authTime) {
        return new StaffIdentity(ISSUER, subject, "Nguyễn Văn A", "NV001", "OPS", List.of("ops-view"),
                List.of("pwd", "mfa"), authTime);
    }

    @Test
    void step_up_buoc_idp_dang_nhap_lai_va_chi_day_auth_time_cua_phien_hien_tai() {
        var session = loggedIn();
        w.clock.advance(Duration.ofMinutes(30));
        String url = broker.beginStepUp(session.id(), session.userId());
        assertThat(url).contains("prompt=login");
        identity = reauthenticatedAt("sub-1", w.clock.instant());

        String code = broker.completeLogin("c", stateOf(url));
        broker.exchange(code);

        var after = w.sessions.findActive(session.id()).orElseThrow();
        assertThat(after.authenticatedAt()).isEqualTo(w.clock.instant());
        assertThat(after.createdAt()).isEqualTo(session.createdAt());
        assertThat(w.sessions.listActive(session.userId())).hasSize(1);
        assertThat(w.issuer.last.authTime()).isEqualTo(w.clock.instant());
        assertThat(w.outbox.messages).filteredOn(m -> m.topic().equals(Topics.LOGIN_SUCCEEDED))
                .extracting(m -> ((com.vsp.identity.auth.api.LoginSucceededPayload) m.payload()).method())
                .containsExactly("sso", "sso-step-up");
    }

    @Test
    void idp_khong_xac_thuc_lai_thi_tu_choi_step_up() {
        var session = loggedIn();
        w.clock.advance(Duration.ofMinutes(30));
        String url = broker.beginStepUp(session.id(), session.userId());
        // IdP bỏ qua prompt=login và trả auth_time của lần đăng nhập cũ.
        identity = reauthenticatedAt("sub-1", session.createdAt());

        assertThatThrownBy(() -> broker.completeLogin("c", stateOf(url)))
                .satisfies(e -> assertThat(code(e)).isEqualTo(IdentityError.FORBIDDEN));
        String url2 = broker.beginStepUp(session.id(), session.userId());
        identity = reauthenticatedAt("sub-1", null);
        assertThatThrownBy(() -> broker.completeLogin("c", stateOf(url2)))
                .satisfies(e -> assertThat(code(e)).isEqualTo(IdentityError.FORBIDDEN));
        assertThat(w.sessions.findActive(session.id()).orElseThrow().authenticatedAt()).isEqualTo(session.createdAt());
    }

    @Test
    void xac_thuc_lai_bang_tai_khoan_khac_bi_tu_choi() {
        var session = loggedIn();
        identity = new StaffIdentity(ISSUER, "sub-2", "B", "NV002", null, List.of(), List.of("mfa"));
        broker.completeLogin("c", begin());
        String url = broker.beginStepUp(session.id(), session.userId());
        identity = reauthenticatedAt("sub-2", w.clock.instant());

        assertThatThrownBy(() -> broker.completeLogin("c", stateOf(url)))
                .satisfies(e -> assertThat(code(e)).isEqualTo(IdentityError.FORBIDDEN));
    }

    @Test
    void step_up_cho_phien_nguoi_khac_hoac_phien_da_thu_hoi_bi_tu_choi() {
        var session = loggedIn();

        assertThatThrownBy(() -> broker.beginStepUp(session.id(), UUID.randomUUID()))
                .satisfies(e -> assertThat(code(e)).isEqualTo(IdentityError.FORBIDDEN));
        String url = broker.beginStepUp(session.id(), session.userId());
        w.sessions.revoke(session.id(), "LOGOUT");
        identity = reauthenticatedAt("sub-1", w.clock.instant());
        assertThatThrownBy(() -> broker.completeLogin("c", stateOf(url)))
                .satisfies(e -> assertThat(code(e)).isEqualTo(IdentityError.SESSION_REVOKED));
        assertThatThrownBy(() -> broker.beginStepUp(session.id(), session.userId()))
                .satisfies(e -> assertThat(code(e)).isEqualTo(IdentityError.SESSION_REVOKED));
    }
}
