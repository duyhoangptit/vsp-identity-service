package com.vsp.identity.security;

import static org.mockito.ArgumentMatchers.any;
import static org.mockito.ArgumentMatchers.anyInt;
import static org.mockito.ArgumentMatchers.eq;
import static org.mockito.Mockito.doThrow;
import static org.mockito.Mockito.inOrder;
import static org.mockito.Mockito.never;
import static org.mockito.Mockito.verify;
import static org.mockito.Mockito.when;
import static org.springframework.test.web.servlet.request.MockMvcRequestBuilders.delete;
import static org.springframework.test.web.servlet.request.MockMvcRequestBuilders.get;
import static org.springframework.test.web.servlet.request.MockMvcRequestBuilders.post;
import static org.springframework.test.web.servlet.request.MockMvcRequestBuilders.put;
import static org.springframework.test.web.servlet.result.MockMvcResultMatchers.content;
import static org.springframework.test.web.servlet.result.MockMvcResultMatchers.jsonPath;
import static org.springframework.test.web.servlet.result.MockMvcResultMatchers.status;

import com.nimbusds.jose.JOSEObjectType;
import com.nimbusds.jose.JWSAlgorithm;
import com.nimbusds.jose.JWSHeader;
import com.nimbusds.jose.crypto.ECDSASigner;
import com.nimbusds.jose.jwk.ECKey;
import com.nimbusds.jwt.JWTClaimsSet;
import com.nimbusds.jwt.SignedJWT;
import java.time.Clock;
import java.time.Duration;
import java.time.Instant;
import java.util.Date;
import java.util.List;
import java.util.Map;
import java.util.Optional;
import java.util.Set;
import java.util.UUID;
import org.junit.jupiter.api.Test;
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.boot.test.context.TestConfiguration;
import org.springframework.boot.webmvc.test.autoconfigure.WebMvcTest;
import org.springframework.context.annotation.Bean;
import org.springframework.context.annotation.Import;
import org.springframework.data.redis.RedisConnectionFailureException;
import org.springframework.http.MediaType;
import org.springframework.test.context.bean.override.mockito.MockitoBean;
import org.springframework.test.web.servlet.MockMvc;
import com.vsp.identity.shared.infrastructure.security.IdentitySecurityConfig;
import com.vsp.identity.account.api.AccountApi;
import com.vsp.identity.account.infrastructure.web.AdminAccountController;
import com.vsp.identity.rbac.api.AppAccessApi;
import com.vsp.identity.rbac.api.ApplicationView;
import com.vsp.identity.rbac.api.AssignmentOutcome;
import com.vsp.identity.rbac.api.AssignmentRequestView;
import com.vsp.identity.rbac.api.RecertificationDueView;
import com.vsp.identity.rbac.api.RoleView;
import com.vsp.identity.shared.kernel.DomainException;
import com.vsp.identity.shared.kernel.IdentityError;
import com.vsp.identity.rbac.api.RbacApi;
import com.vsp.identity.rbac.infrastructure.web.AdminRbacController;
import com.vsp.identity.account.api.ContactsView;
import com.vsp.identity.account.infrastructure.web.InternalContactsController;
import com.vsp.identity.auth.api.AuthApi;
import com.vsp.identity.shared.port.RateLimiterPort;
import com.vsp.identity.auth.infrastructure.web.AuthController;
import com.vsp.identity.mfa.api.OtpIssued;
import com.vsp.identity.policy.api.PolicyApi;
import com.vsp.identity.policy.api.TenantApi;
import com.vsp.identity.policy.application.PolicyQueryService;
import com.vsp.identity.policy.application.TenantQueryService;
import com.vsp.identity.policy.domain.RealmType;
import com.vsp.identity.policy.domain.Tenant;
import com.vsp.identity.policy.domain.TenantRepository;
import com.vsp.identity.session.api.SessionApi;
import com.vsp.identity.session.api.SessionView;
import com.vsp.identity.session.infrastructure.web.MySessionsController;
import com.vsp.identity.shared.infrastructure.web.ProblemExceptionHandler;
import com.vsp.identity.support.Fakes;
import com.vsp.identity.token.infrastructure.jwt.LocalSigningKeyProvider;
import com.vsp.identity.token.infrastructure.web.JwksController;

@WebMvcTest(controllers = {AuthController.class, MySessionsController.class, JwksController.class,
        InternalContactsController.class, AdminRbacController.class, AdminAccountController.class,
        com.vsp.identity.auth.infrastructure.web.MePasswordController.class,
        com.vsp.identity.staffbroker.infrastructure.web.StaffSsoController.class,
        com.vsp.identity.session.infrastructure.web.InternalSessionsController.class,
        com.vsp.identity.rbac.infrastructure.web.InternalAuthzController.class,
        com.vsp.identity.shared.infrastructure.web.InternalTokenIntrospectionController.class,
        com.vsp.identity.auth.infrastructure.web.MeIdentifiersController.class,
        com.vsp.identity.staffbroker.infrastructure.web.AdminStaffController.class,
        com.vsp.identity.staffbroker.infrastructure.web.StaffStepUpController.class,
        com.vsp.identity.staffbroker.infrastructure.web.StaffPasswordController.class,
        com.vsp.identity.auth.infrastructure.web.SocialAuthController.class,
        com.vsp.identity.auth.infrastructure.web.PartnerOidcController.class,
        com.vsp.identity.auth.infrastructure.web.DeviceKeyController.class,
        com.vsp.identity.device.infrastructure.web.MyDevicesController.class,
        com.vsp.identity.policy.infrastructure.web.AdminPolicyController.class,
        com.vsp.identity.token.infrastructure.web.AdminSigningKeyController.class,
        com.vsp.identity.rbac.infrastructure.web.MeAuthzController.class,
        com.vsp.identity.staffbroker.infrastructure.web.MeStaffProfileController.class,
        com.vsp.identity.session.infrastructure.web.AdminSessionsController.class,
        com.vsp.identity.rbac.infrastructure.web.AdminRoleCatalogController.class,
        com.vsp.identity.account.infrastructure.web.InternalCustomersController.class})
@Import({IdentitySecurityConfig.class, ProblemExceptionHandler.class, SecurityChainTest.Beans.class})
@org.springframework.test.context.TestPropertySource(properties = {
        "identity.internal.session-revoke-callers=fraud",
        "identity.internal.introspect-callers=api-gateway",
        "identity.internal.authz-context-callers=booking,api-gateway",
        "identity.internal.customer-admin-callers=customer"})
class SecurityChainTest {

    static final String CUSTOMER_ISS = "http://localhost/t/ticket-customer";
    static final String STAFF_ISS = "http://localhost/t/ticket-staff";

    @TestConfiguration
    static class Beans {
        @Bean
        LocalSigningKeyProvider signingKeyProvider() {
            return new LocalSigningKeyProvider("t");
        }

        @Bean
        TenantApi tenantApi() {
            TenantRepository repository = new TenantRepository() {
                private final List<Tenant> all = List.of(
                        new Tenant(1, "ticket-customer", RealmType.CUSTOMER, CUSTOMER_ISS, true),
                        new Tenant(2, "ticket-staff", RealmType.STAFF, STAFF_ISS, true));

                @Override
                public Optional<Tenant> findByCode(String code) {
                    return all.stream().filter(t -> t.code().equals(code)).findFirst();
                }

                @Override
                public Optional<Tenant> findById(int id) {
                    return all.stream().filter(t -> t.id() == id).findFirst();
                }

                @Override
                public List<Tenant> findAllActive() {
                    return all;
                }
            };
            return new TenantQueryService(repository, Clock.systemUTC(), Duration.ofSeconds(60));
        }

        @Bean
        PolicyApi policyApi(TenantApi tenants) {
            return new PolicyQueryService(new Fakes.MemoryTenantPolicyRepository(), tenants, Clock.systemUTC(),
                    Duration.ofSeconds(60));
        }
    }

    @Autowired
    MockMvc mvc;
    @Autowired
    LocalSigningKeyProvider keys;
    @MockitoBean
    AuthApi auth;
    @MockitoBean
    SessionApi sessions;
    @MockitoBean
    AccountApi accounts;
    @MockitoBean
    RateLimiterPort limiter;
    @MockitoBean
    com.vsp.identity.account.api.CustomerAdminApi customerAdmin;
    @MockitoBean
    RbacApi rbac;
    @MockitoBean
    AppAccessApi appAccess;
    @MockitoBean
    com.vsp.identity.staffbroker.api.StaffBrokerApi broker;
    @MockitoBean
    com.vsp.identity.staffbroker.api.StaffPasswordAuthApi staffPassword;
    @MockitoBean
    com.vsp.identity.auth.api.IdentifierChangeApi identifierChange;
    @MockitoBean
    com.vsp.identity.staffbroker.api.StaffDirectoryApi directory;
    @MockitoBean
    com.vsp.identity.auth.api.SocialLoginApi social;
    @MockitoBean
    com.vsp.identity.auth.api.PartnerLoginApi partners;
    @MockitoBean
    com.vsp.identity.auth.api.DeviceKeyAuthApi deviceKeyAuth;
    @MockitoBean
    com.vsp.identity.device.api.DeviceApi devices;
    @MockitoBean
    com.vsp.identity.policy.api.PolicyAdminApi policyAdmin;
    @MockitoBean
    com.vsp.identity.token.api.SigningKeyAdminApi signingKeys;
    @MockitoBean
    com.vsp.identity.shared.port.StaffRefPort staffRefs;
    @MockitoBean
    com.vsp.identity.rbac.api.RoleCatalogApi roleCatalog;

    private final UUID uid = UUID.randomUUID();
    private final UUID sid = UUID.randomUUID();

    private String token(String tenant, String issuer, String audience, Instant iat, Instant exp, ECKey signWith)
            throws Exception {
        JWTClaimsSet claims = new JWTClaimsSet.Builder().issuer(issuer).subject(uid.toString()).audience(audience)
                .jwtID("jti-1").issueTime(Date.from(iat)).expirationTime(Date.from(exp))
                .claim("sid", sid.toString()).claim("chn", "APP").claim("acr", "1")
                .claim("auth_time", iat.getEpochSecond()).build();
        SignedJWT jwt = new SignedJWT(new JWSHeader.Builder(JWSAlgorithm.ES256).keyID(signWith.getKeyID())
                .type(JOSEObjectType.JWT).build(), claims);
        jwt.sign(new ECDSASigner(signWith));
        return jwt.serialize();
    }

    private String tokenWithoutAuthTime() throws Exception {
        Instant now = Instant.now();
        JWTClaimsSet claims = new JWTClaimsSet.Builder().issuer(CUSTOMER_ISS).subject(uid.toString())
                .audience("ticket-platform").jwtID("jti-3").issueTime(Date.from(now.minusSeconds(5)))
                .expirationTime(Date.from(now.plusSeconds(900))).claim("sid", sid.toString()).claim("chn", "APP")
                .claim("acr", "1").build();
        var key = keys.activeKey("ticket-customer");
        SignedJWT jwt = new SignedJWT(new JWSHeader.Builder(JWSAlgorithm.ES256).keyID(key.getKeyID())
                .type(JOSEObjectType.JWT).build(), claims);
        jwt.sign(new ECDSASigner(key));
        return jwt.serialize();
    }

    private String valid() throws Exception {
        Instant now = Instant.now();
        return token("ticket-customer", CUSTOMER_ISS, "ticket-platform", now.minusSeconds(5), now.plusSeconds(900),
                keys.activeKey("ticket-customer"));
    }

    private String bearer(String token) {
        return "Bearer " + token;
    }

    private SessionView view(UUID id, UUID owner, Instant createdAt) {
        return new SessionView(id, owner, 1, "APP", "dev-1", List.of("otp"), 1, createdAt,
                createdAt.plus(Duration.ofDays(30)));
    }

    // ---- công khai

    @Test
    void otp_send_khong_can_token() throws Exception {
        when(auth.requestLoginOtp(any())).thenReturn(new OtpIssued(Instant.now().plusSeconds(300), 60));
        mvc.perform(post("/api/v1/auth/otp/send").contentType(MediaType.APPLICATION_JSON)
                .content("{\"phone\":\"0912345678\"}")).andExpect(status().isOk());
    }

    @Test
    void device_key_challenge_va_login_khong_can_token() throws Exception {
        when(deviceKeyAuth.loginChallenge(any(), any())).thenReturn(
                new com.vsp.identity.device.api.DeviceChallengeView("c1", "n1", Instant.now().plusSeconds(120)));
        when(deviceKeyAuth.login(any())).thenReturn(new com.vsp.identity.auth.api.AuthResult(uid, false,
                new com.vsp.identity.token.api.TokenPair("a", "r", "Bearer", 900)));

        mvc.perform(post("/api/v1/auth/device-key/challenge").contentType(MediaType.APPLICATION_JSON)
                .content("{\"credentialId\":\"cred-1\"}")).andExpect(status().isOk());
        mvc.perform(post("/api/v1/auth/device-key/login").contentType(MediaType.APPLICATION_JSON)
                .content("{\"challengeId\":\"c1\",\"credentialId\":\"cred-1\",\"signature\":\"s\","
                        + "\"channel\":\"APP\"}")).andExpect(status().isOk());
    }

    @Test
    void device_key_register_va_thiet_bi_cua_toi_can_token() throws Exception {
        mvc.perform(post("/api/v1/auth/device-key/register/challenge")).andExpect(status().isUnauthorized());
        mvc.perform(post("/api/v1/auth/device-key/register").contentType(MediaType.APPLICATION_JSON)
                .content("{}")).andExpect(status().isUnauthorized());
        mvc.perform(get("/api/v1/me/devices")).andExpect(status().isUnauthorized());
        mvc.perform(delete("/api/v1/me/devices/" + UUID.randomUUID())).andExpect(status().isUnauthorized());
    }

    @Test
    void thiet_bi_cua_toi_co_token() throws Exception {
        when(sessions.findActive(sid)).thenReturn(Optional.of(view(sid, uid, Instant.now())));
        mvc.perform(get("/api/v1/me/devices").header("Authorization", bearer(valid())))
                .andExpect(status().isOk());
    }

    @Test
    void jwks_cong_khai() throws Exception {
        mvc.perform(get("/t/ticket-customer/.well-known/jwks.json")).andExpect(status().isOk());
    }

    // ---- cần đăng nhập

    @Test
    void khong_co_token_tra_401_idn_4010_dang_problem_json() throws Exception {
        mvc.perform(post("/api/v1/auth/logout").contentType(MediaType.APPLICATION_JSON)
                        .content("{\"refreshToken\":\"r\"}"))
                .andExpect(status().isUnauthorized())
                .andExpect(content().contentTypeCompatibleWith("application/problem+json"))
                .andExpect(jsonPath("$.code").value("IDN-4010"));
    }

    @Test
    void logout_dung_sid_trong_token_khong_tin_header() throws Exception {
        mvc.perform(post("/api/v1/auth/logout").header("Authorization", bearer(valid()))
                        .header("X-Session-Id", UUID.randomUUID().toString())
                        .contentType(MediaType.APPLICATION_JSON).content("{\"refreshToken\":\"r\"}"))
                .andExpect(status().isNoContent());
        verify(auth).logout(sid, "r");
    }

    @Test
    void logout_all_dung_sub_trong_token() throws Exception {
        mvc.perform(post("/api/v1/auth/logout-all").header("Authorization", bearer(valid())))
                .andExpect(status().isNoContent());
        verify(auth).logoutAll(uid);
    }

    @Test
    void me_sessions_tra_danh_sach_va_danh_dau_phien_hien_tai() throws Exception {
        UUID other = UUID.randomUUID();
        Instant now = Instant.now();
        when(sessions.listActive(uid)).thenReturn(List.of(view(sid, uid, now), view(other, uid, now.minusSeconds(60))));
        mvc.perform(get("/api/v1/me/sessions").header("Authorization", bearer(valid())))
                .andExpect(status().isOk())
                .andExpect(jsonPath("$[0].sessionId").value(sid.toString()))
                .andExpect(jsonPath("$[0].current").value(true))
                .andExpect(jsonPath("$[1].sessionId").value(other.toString()))
                .andExpect(jsonPath("$[1].current").value(false));
    }

    @Test
    void xoa_phien_cua_chinh_minh_thu_hoi_phien() throws Exception {
        UUID other = UUID.randomUUID();
        when(sessions.findActive(other)).thenReturn(Optional.of(view(other, uid, Instant.now())));
        mvc.perform(delete("/api/v1/me/sessions/" + other).header("Authorization", bearer(valid())))
                .andExpect(status().isNoContent());
        verify(sessions).revoke(other, "LOGOUT");
    }

    @Test
    void xoa_phien_cua_nguoi_khac_tra_404_va_khong_thu_hoi() throws Exception {
        UUID foreign = UUID.randomUUID();
        when(sessions.findActive(foreign)).thenReturn(Optional.of(view(foreign, UUID.randomUUID(), Instant.now())));
        mvc.perform(delete("/api/v1/me/sessions/" + foreign).header("Authorization", bearer(valid())))
                .andExpect(status().isNotFound()).andExpect(jsonPath("$.code").value("IDN-4041"));
        verify(sessions, never()).revoke(eq(foreign), any());
    }

    // ---- token xấu

    @Test
    void token_het_han_bi_tu_choi() throws Exception {
        Instant now = Instant.now();
        String expired = token("ticket-customer", CUSTOMER_ISS, "ticket-platform", now.minusSeconds(2000),
                now.minusSeconds(1000), keys.activeKey("ticket-customer"));
        mvc.perform(get("/api/v1/me/sessions").header("Authorization", bearer(expired)))
                .andExpect(status().isUnauthorized()).andExpect(jsonPath("$.code").value("IDN-4010"));
    }

    @Test
    void token_ky_bang_khoa_realm_khac_bi_tu_choi() throws Exception {
        Instant now = Instant.now();
        String forged = token("ticket-customer", CUSTOMER_ISS, "ticket-platform", now.minusSeconds(5),
                now.plusSeconds(900), keys.activeKey("ticket-staff"));
        mvc.perform(get("/api/v1/me/sessions").header("Authorization", bearer(forged)))
                .andExpect(status().isUnauthorized());
    }

    @Test
    void token_cua_issuer_la_bi_tu_choi() throws Exception {
        Instant now = Instant.now();
        String foreign = token("x", "http://evil.example/t/ticket-customer", "ticket-platform",
                now.minusSeconds(5), now.plusSeconds(900), keys.activeKey("ticket-customer"));
        mvc.perform(get("/api/v1/me/sessions").header("Authorization", bearer(foreign)))
                .andExpect(status().isUnauthorized());
    }

    @Test
    void token_sai_audience_bi_tu_choi() throws Exception {
        Instant now = Instant.now();
        String wrong = token("ticket-customer", CUSTOMER_ISS, "payment", now.minusSeconds(5), now.plusSeconds(900),
                keys.activeKey("ticket-customer"));
        mvc.perform(get("/api/v1/me/sessions").header("Authorization", bearer(wrong)))
                .andExpect(status().isUnauthorized());
    }

    @Test
    void chuoi_rac_khong_phai_jwt_bi_tu_choi() throws Exception {
        mvc.perform(get("/api/v1/me/sessions").header("Authorization", "Bearer khong-phai-jwt"))
                .andExpect(status().isUnauthorized());
    }

    @Test
    void phien_da_thu_hoi_tra_401_idn_4013() throws Exception {
        when(sessions.isTokenRevoked(eq(sid), eq(uid), any())).thenReturn(true);
        mvc.perform(get("/api/v1/me/sessions").header("Authorization", bearer(valid())))
                .andExpect(status().isUnauthorized()).andExpect(jsonPath("$.code").value("IDN-4013"));
    }

    @Test
    void redis_loi_khi_kiem_thu_hoi_tra_503_fail_closed() throws Exception {
        when(sessions.isTokenRevoked(any(), any(), any())).thenThrow(new RedisConnectionFailureException("down"));
        mvc.perform(get("/api/v1/me/sessions").header("Authorization", bearer(valid())))
                .andExpect(status().isServiceUnavailable()).andExpect(jsonPath("$.code").value("IDN-5031"));
    }

    @Test
    void duong_dan_internal_bi_chan_cho_toi_khi_co_mtls() throws Exception {
        mvc.perform(get("/internal/v1/users/" + uid + "/contacts").header("Authorization", bearer(valid())))
                .andExpect(status().isForbidden()).andExpect(jsonPath("$.code").value("IDN-4031"));
    }

    // ---- /internal/v1/users/{id}/contacts (mTLS theo CN)

    private java.security.cert.X509Certificate cert(String subject) {
        var cert = org.mockito.Mockito.mock(java.security.cert.X509Certificate.class);
        var principal = new javax.security.auth.x500.X500Principal(subject);
        when(cert.getSubjectX500Principal()).thenReturn(principal);
        when(cert.getSubjectDN()).thenReturn(principal);
        return cert;
    }

    private org.springframework.test.web.servlet.request.RequestPostProcessor clientCert(String subject) {
        var cert = cert(subject);
        return request -> {
            request.setAttribute("jakarta.servlet.request.X509Certificate",
                    new java.security.cert.X509Certificate[] {cert});
            return request;
        };
    }

    @Test
    void contacts_cho_customer_co_chung_chi_hop_le() throws Exception {
        when(limiter.tryAcquire(any(), org.mockito.ArgumentMatchers.anyInt(), any())).thenReturn(true);
        when(accounts.contactsOf(uid, "customer")).thenReturn(new ContactsView(uid, "+84912345678", null));

        mvc.perform(get("/internal/v1/users/" + uid + "/contacts").with(clientCert("CN=customer,O=hsr")))
                .andExpect(status().isOk())
                .andExpect(jsonPath("$.phone").value("+84912345678"))
                .andExpect(org.springframework.test.web.servlet.result.MockMvcResultMatchers.header()
                        .string("Cache-Control", org.hamcrest.Matchers.containsString("no-store")));
    }

    @Test
    void contacts_khong_chung_chi_bi_chan() throws Exception {
        mvc.perform(get("/internal/v1/users/" + uid + "/contacts")).andExpect(status().isUnauthorized());
        verify(accounts, never()).contactsOf(any(), any());
    }

    @Test
    void contacts_service_khac_bi_chan() throws Exception {
        mvc.perform(get("/internal/v1/users/" + uid + "/contacts").with(clientCert("CN=pos")))
                .andExpect(status().isUnauthorized());
        verify(accounts, never()).contactsOf(any(), any());
    }

    @Test
    void contacts_token_nguoi_dung_khong_du_quyen() throws Exception {
        when(sessions.findActive(sid)).thenReturn(Optional.of(view(sid, uid, Instant.now())));
        mvc.perform(get("/internal/v1/users/" + uid + "/contacts").header("Authorization", bearer(valid())))
                .andExpect(status().isForbidden());
        verify(accounts, never()).contactsOf(any(), any());
    }

    @Test
    void contacts_vuot_gioi_han_tra_429() throws Exception {
        when(limiter.tryAcquire(any(), org.mockito.ArgumentMatchers.anyInt(), any())).thenReturn(false);

        mvc.perform(get("/internal/v1/users/" + uid + "/contacts").with(clientCert("CN=customer")))
                .andExpect(status().isTooManyRequests());
        verify(accounts, never()).contactsOf(any(), any());
    }

    // ---- /internal/v1/customers/** (mTLS, CN customer)

    @Test
    void customers_lookup_cho_customer_service() throws Exception {
        when(limiter.tryAcquire(any(), org.mockito.ArgumentMatchers.anyInt(), any())).thenReturn(true);
        when(customerAdmin.lookupByPhone("+84912345678", "customer")).thenReturn(Optional.of(
                new com.vsp.identity.account.api.CustomerAdminApi.CustomerStatus(uid, "ACTIVE")));

        mvc.perform(post("/internal/v1/customers/lookup").with(clientCert("CN=customer"))
                        .contentType("application/json").content("{\"phone\":\"+84912345678\"}"))
                .andExpect(status().isOk())
                .andExpect(jsonPath("$.userId").value(uid.toString()))
                .andExpect(jsonPath("$.status").value("ACTIVE"))
                .andExpect(org.springframework.test.web.servlet.result.MockMvcResultMatchers.header()
                        .string("Cache-Control", org.hamcrest.Matchers.containsString("no-store")));
    }

    @Test
    void customers_lookup_khong_thay_tra_404() throws Exception {
        when(limiter.tryAcquire(any(), org.mockito.ArgumentMatchers.anyInt(), any())).thenReturn(true);
        when(customerAdmin.lookupByPhone(any(), any())).thenReturn(Optional.empty());

        mvc.perform(post("/internal/v1/customers/lookup").with(clientCert("CN=customer"))
                        .contentType("application/json").content("{\"phone\":\"+84912345678\"}"))
                .andExpect(status().isNotFound());
    }

    @Test
    void customers_lookup_vuot_gioi_han_tra_429() throws Exception {
        when(limiter.tryAcquire(any(), org.mockito.ArgumentMatchers.anyInt(), any())).thenReturn(false);

        mvc.perform(post("/internal/v1/customers/lookup").with(clientCert("CN=customer"))
                        .contentType("application/json").content("{\"phone\":\"+84912345678\"}"))
                .andExpect(status().isTooManyRequests());
        verify(customerAdmin, never()).lookupByPhone(any(), any());
    }

    @Test
    void customers_status_va_chi_tiet() throws Exception {
        when(customerAdmin.statuses(List.of(uid))).thenReturn(List.of(
                new com.vsp.identity.account.api.CustomerAdminApi.CustomerStatus(uid, "DISABLED")));
        when(customerAdmin.detail(uid, "customer")).thenReturn(Optional.of(
                new com.vsp.identity.account.api.CustomerAdminApi.CustomerAccountDetail(uid, "ACTIVE", null,
                        Instant.parse("2026-11-01T00:00:00Z"), null, "+84******678", null, List.of("GOOGLE"))));

        mvc.perform(post("/internal/v1/customers/status").with(clientCert("CN=customer"))
                        .contentType("application/json").content("{\"userIds\":[\"" + uid + "\"]}"))
                .andExpect(status().isOk())
                .andExpect(jsonPath("$[0].status").value("DISABLED"));
        mvc.perform(get("/internal/v1/customers/" + uid).with(clientCert("CN=customer")))
                .andExpect(status().isOk())
                .andExpect(jsonPath("$.phoneMasked").value("+84******678"))
                .andExpect(jsonPath("$.federatedProviders[0]").value("GOOGLE"));
    }

    @Test
    void customers_vo_hieu_va_kich_hoat_tra_204() throws Exception {
        UUID agent = UUID.randomUUID();
        mvc.perform(post("/internal/v1/customers/" + uid + "/disable").with(clientCert("CN=customer"))
                        .contentType("application/json")
                        .content("{\"reasonCode\":\"FRAUD\",\"actorUserId\":\"" + agent + "\"}"))
                .andExpect(status().isNoContent());
        mvc.perform(post("/internal/v1/customers/" + uid + "/enable").with(clientCert("CN=customer"))
                        .contentType("application/json").content("{\"actorUserId\":\"" + agent + "\"}"))
                .andExpect(status().isNoContent());
        verify(customerAdmin).disable(uid, "FRAUD", agent);
        verify(customerAdmin).enable(uid, agent);
    }

    @Test
    void customers_thieu_nguoi_thao_tac_tra_422() throws Exception {
        mvc.perform(post("/internal/v1/customers/" + uid + "/disable").with(clientCert("CN=customer"))
                        .contentType("application/json").content("{\"reasonCode\":\"FRAUD\"}"))
                .andExpect(status().isUnprocessableEntity());
        verify(customerAdmin, never()).disable(any(), any(), any());
    }

    @Test
    void customers_service_khac_hoac_token_nguoi_dung_bi_chan() throws Exception {
        mvc.perform(get("/internal/v1/customers/" + uid).with(clientCert("CN=fraud")))
                .andExpect(status().isForbidden());
        mvc.perform(get("/internal/v1/customers/" + uid).with(clientCert("CN=pos")))
                .andExpect(status().isUnauthorized());
        mvc.perform(get("/internal/v1/customers/" + uid)).andExpect(status().isUnauthorized());
        when(sessions.findActive(sid)).thenReturn(Optional.of(view(sid, uid, Instant.now())));
        mvc.perform(post("/internal/v1/customers/" + uid + "/disable").header("Authorization", bearer(valid()))
                        .contentType("application/json")
                        .content("{\"reasonCode\":\"FRAUD\",\"actorUserId\":\"" + uid + "\"}"))
                .andExpect(status().isForbidden());
        verify(customerAdmin, never()).detail(any(), any());
        verify(customerAdmin, never()).disable(any(), any(), any());
    }

    @Test
    void internal_khac_van_dong() throws Exception {
        mvc.perform(post("/internal/v1/sessions/" + sid + "/revoke").with(clientCert("CN=customer")))
                .andExpect(status().is4xxClientError());
    }

    // ---- /api/v1/admin (quyền theo vai trò hiện hành)

    private void grant(String... permissions) {
        when(rbac.permissionsOf(uid)).thenReturn(java.util.Set.of(permissions));
    }

    /** Mặc định mọi id là tài khoản realm nhân viên (tenant 2); test khách tự stub id riêng. */
    @org.junit.jupiter.api.BeforeEach
    void staffTargetsByDefault() {
        when(accounts.findById(any())).thenAnswer(inv -> Optional.of(
                new com.vsp.identity.account.api.AccountView(inv.getArgument(0), 2, "ACTIVE")));
    }

    private UUID customerTarget() {
        UUID id = UUID.randomUUID();
        when(accounts.findById(id)).thenReturn(Optional.of(
                new com.vsp.identity.account.api.AccountView(id, 1, "ACTIVE")));
        return id;
    }

    @Test
    void admin_users_id_tai_khoan_khach_tra_404() throws Exception {
        grant("identity.user.manage", "identity.role.approve");
        UUID target = customerTarget();
        String t = bearer(valid());
        mvc.perform(post("/api/v1/admin/users/" + target + "/disable").header("Authorization", t)
                        .contentType(MediaType.APPLICATION_JSON).content("{\"reason\":\"X\"}"))
                .andExpect(status().isNotFound()).andExpect(jsonPath("$.code").value("IDN-4041"));
        mvc.perform(post("/api/v1/admin/users/" + target + "/enable").header("Authorization", t))
                .andExpect(status().isNotFound());
        mvc.perform(put("/api/v1/admin/users/" + target + "/roles").header("Authorization", t)
                        .contentType(MediaType.APPLICATION_JSON).content("{\"roleCode\":\"OPS_STAFF\"}"))
                .andExpect(status().isNotFound());
        mvc.perform(delete("/api/v1/admin/users/" + target + "/roles/OPS_STAFF").header("Authorization", t))
                .andExpect(status().isNotFound());
        mvc.perform(post("/api/v1/admin/users/" + target + "/simulate").header("Authorization", t)
                        .contentType(MediaType.APPLICATION_JSON).content("{\"permission\":\"ticket.trip.view\"}"))
                .andExpect(status().isNotFound());
        mvc.perform(post("/api/v1/admin/users/" + target + "/roles/OPS_STAFF/recertify").header("Authorization", t))
                .andExpect(status().isNotFound());
        verify(accounts, never()).disable(any(), any(), any(), any());
        verify(accounts, never()).enable(any(), any());
        verify(rbac, never()).assign(any());
        verify(rbac, never()).revoke(any(), any(), any(), any());
        verify(rbac, never()).recertify(any(), any(), any(), any());
    }

    @Test
    void admin_users_id_tai_khoan_khong_ton_tai_hoac_da_xoa_tra_404() throws Exception {
        grant("identity.user.manage");
        UUID missing = UUID.randomUUID();
        UUID deleted = UUID.randomUUID();
        when(accounts.findById(missing)).thenReturn(Optional.empty());
        when(accounts.findById(deleted)).thenReturn(Optional.of(
                new com.vsp.identity.account.api.AccountView(deleted, 2, "DELETED")));
        for (UUID id : List.of(missing, deleted)) {
            mvc.perform(post("/api/v1/admin/users/" + id + "/enable").header("Authorization", bearer(valid())))
                    .andExpect(status().isNotFound());
        }
    }

    @Test
    void admin_users_id_khong_quyen_tra_403_truoc_khi_kiem_realm() throws Exception {
        grant();
        mvc.perform(post("/api/v1/admin/users/" + customerTarget() + "/enable").header("Authorization", bearer(valid())))
                .andExpect(status().isForbidden()).andExpect(jsonPath("$.code").value("IDN-4031"));
    }

    @Test
    void admin_users_id_token_cu_tra_4034_truoc_khi_kiem_realm() throws Exception {
        grant("identity.user.manage");
        mvc.perform(post("/api/v1/admin/users/" + customerTarget() + "/enable")
                        .header("Authorization", bearer(loggedInMinutesAgo(30))))
                .andExpect(status().isForbidden()).andExpect(jsonPath("$.code").value("IDN-4034"));
    }

    @Test
    void admin_khong_token_bi_chan() throws Exception {
        mvc.perform(post("/api/v1/admin/users/" + uid + "/enable")).andExpect(status().isUnauthorized());
    }

    @Test
    void admin_co_token_nhung_thieu_quyen_bi_403() throws Exception {
        grant();
        mvc.perform(post("/api/v1/admin/users/" + uid + "/enable").header("Authorization", bearer(valid())))
                .andExpect(status().isForbidden()).andExpect(jsonPath("$.code").value("IDN-4031"));
        verify(accounts, never()).enable(any(), any());
    }

    @Test
    void admin_quyen_manage_khong_duoc_duyet_vai_tro() throws Exception {
        grant("identity.user.manage");
        mvc.perform(post("/api/v1/admin/role-assignments/" + UUID.randomUUID() + "/approve")
                .header("Authorization", bearer(valid()))).andExpect(status().isForbidden());
        verify(rbac, never()).approve(any(), any());
    }

    @Test
    void admin_vo_hieu_hoa_truyen_nguoi_goi() throws Exception {
        grant("identity.user.manage");
        UUID target = UUID.randomUUID();
        mvc.perform(post("/api/v1/admin/users/" + target + "/disable").header("Authorization", bearer(valid()))
                .contentType(MediaType.APPLICATION_JSON).content("{\"reason\":\"NGHI_NGHI\"}"))
                .andExpect(status().isNoContent());
        verify(accounts).disable(target, "NGHI_NGHI", null, uid);
    }

    @Test
    void khoa_nhan_ma_va_ghi_chu() throws Exception {
        grant("identity.user.manage");
        UUID target = UUID.randomUUID();
        mvc.perform(post("/api/v1/admin/users/" + target + "/disable").header("Authorization", bearer(valid()))
                .contentType(MediaType.APPLICATION_JSON).content("{\"reasonCode\":\"OTHER\",\"note\":\"  Chuyển công ty con \"}"))
                .andExpect(status().isNoContent());
        verify(accounts).disable(target, "OTHER", "Chuyển công ty con", uid);
    }

    @Test
    void khoa_ma_co_dinh_khong_can_ghi_chu() throws Exception {
        grant("identity.user.manage");
        UUID target = UUID.randomUUID();
        mvc.perform(post("/api/v1/admin/users/" + target + "/disable").header("Authorization", bearer(valid()))
                .contentType(MediaType.APPLICATION_JSON).content("{\"reasonCode\":\"RESIGNED\",\"note\":\" \"}"))
                .andExpect(status().isNoContent());
        verify(accounts).disable(target, "RESIGNED", null, uid);
    }

    @Test
    void khoa_other_thieu_ghi_chu_tra_422() throws Exception {
        grant("identity.user.manage");
        mvc.perform(post("/api/v1/admin/users/" + UUID.randomUUID() + "/disable").header("Authorization", bearer(valid()))
                .contentType(MediaType.APPLICATION_JSON).content("{\"reasonCode\":\"OTHER\",\"note\":\"   \"}"))
                .andExpect(status().isUnprocessableEntity());
        verify(accounts, never()).disable(any(), any(), any(), any());
    }

    @Test
    void khoa_ghi_chu_qua_dai_tra_422() throws Exception {
        grant("identity.user.manage");
        String note = "x".repeat(501);
        mvc.perform(post("/api/v1/admin/users/" + UUID.randomUUID() + "/disable").header("Authorization", bearer(valid()))
                .contentType(MediaType.APPLICATION_JSON).content("{\"reasonCode\":\"OTHER\",\"note\":\"" + note + "\"}"))
                .andExpect(status().isUnprocessableEntity());
        verify(accounts, never()).disable(any(), any(), any(), any());
    }

    @Test
    void khoa_ma_la_hoac_thieu_ca_hai_tra_422() throws Exception {
        grant("identity.user.manage");
        mvc.perform(post("/api/v1/admin/users/" + UUID.randomUUID() + "/disable").header("Authorization", bearer(valid()))
                .contentType(MediaType.APPLICATION_JSON).content("{\"reasonCode\":\"INACTIVE\"}"))
                .andExpect(status().isUnprocessableEntity());
        mvc.perform(post("/api/v1/admin/users/" + UUID.randomUUID() + "/disable").header("Authorization", bearer(valid()))
                .contentType(MediaType.APPLICATION_JSON).content("{}"))
                .andExpect(status().isUnprocessableEntity());
        verify(accounts, never()).disable(any(), any(), any(), any());
    }

    @Test
    void admin_gan_vai_tro_tra_ve_yeu_cau_cho_duyet() throws Exception {
        grant("identity.user.manage");
        UUID target = UUID.randomUUID();
        UUID request = UUID.randomUUID();
        when(rbac.assign(any())).thenReturn(new AssignmentOutcome(false, request));
        mvc.perform(org.springframework.test.web.servlet.request.MockMvcRequestBuilders
                .put("/api/v1/admin/users/" + target + "/roles").header("Authorization", bearer(valid()))
                .contentType(MediaType.APPLICATION_JSON).content("{\"roleCode\":\"SYSTEM_ADMIN\"}"))
                .andExpect(status().isOk()).andExpect(jsonPath("$.active").value(false))
                .andExpect(jsonPath("$.pendingRequestId").value(request.toString()));
    }

    @Test
    void admin_gan_vai_tro_truyen_ly_do() throws Exception {
        grant("identity.user.manage");
        UUID target = UUID.randomUUID();
        when(rbac.assign(any())).thenReturn(new AssignmentOutcome(true, null));
        mvc.perform(put("/api/v1/admin/users/" + target + "/roles").header("Authorization", bearer(valid()))
                        .contentType(MediaType.APPLICATION_JSON).content("{\"roleCode\":\"OPS_STAFF\",\"reason\":\"abc\"}"))
                .andExpect(status().isOk());
        verify(rbac).assign(org.mockito.ArgumentMatchers.argThat(c -> "abc".equals(c.reason())));
        mvc.perform(put("/api/v1/admin/users/" + target + "/roles").header("Authorization", bearer(valid()))
                        .contentType(MediaType.APPLICATION_JSON)
                        .content("{\"roleCode\":\"OPS_STAFF\",\"reason\":\"" + "x".repeat(501) + "\"}"))
                .andExpect(status().isUnprocessableEntity());
    }

    @Test
    void admin_duyet_truyen_nguoi_duyet() throws Exception {
        grant("identity.role.approve");
        UUID request = UUID.randomUUID();
        mvc.perform(post("/api/v1/admin/role-assignments/" + request + "/approve")
                .header("Authorization", bearer(valid()))).andExpect(status().isNoContent());
        verify(rbac).approve(request, uid);
    }

    @Test
    void policy_thieu_quyen_bi_403_khong_de_xuat() throws Exception {
        grant("identity.user.manage");
        mvc.perform(post("/api/v1/admin/policies/ticket-staff/versions").header("Authorization", bearer(valid()))
                .contentType(MediaType.APPLICATION_JSON).content("{\"yaml\":\"version: 2\",\"expectedVersion\":1}"))
                .andExpect(status().isForbidden()).andExpect(jsonPath("$.code").value("IDN-4031"));
        verify(policyAdmin, never()).propose(any());
    }

    @Test
    void policy_de_xuat_truyen_nguoi_goi_va_version_dang_xem() throws Exception {
        grant("identity.policy.manage");
        mvc.perform(post("/api/v1/admin/policies/ticket-staff/versions").header("Authorization", bearer(valid()))
                .contentType(MediaType.APPLICATION_JSON).content("{\"yaml\":\"version: 2\",\"expectedVersion\":1}"))
                .andExpect(status().isCreated());
        verify(policyAdmin).propose(new com.vsp.identity.policy.api.PolicyAdminApi.ProposePolicyCommand(
                "ticket-staff", "version: 2", 1, uid));
    }

    @Test
    void policy_de_xuat_thieu_version_dang_xem_tra_422() throws Exception {
        grant("identity.policy.manage");
        mvc.perform(post("/api/v1/admin/policies/ticket-staff/versions").header("Authorization", bearer(valid()))
                .contentType(MediaType.APPLICATION_JSON).content("{\"yaml\":\"version: 2\"}"))
                .andExpect(status().isUnprocessableEntity()).andExpect(jsonPath("$.code").value("IDN-4222"));
        verify(policyAdmin, never()).propose(any());
    }

    @Test
    void policy_duyet_va_tu_choi_truyen_nguoi_goi_va_can_xac_thuc_gan_day() throws Exception {
        grant("identity.policy.manage");
        mvc.perform(post("/api/v1/admin/policies/ticket-staff/versions/3/approve")
                .header("Authorization", bearer(valid()))).andExpect(status().isOk());
        verify(policyAdmin).approve("ticket-staff", 3, uid);
        mvc.perform(post("/api/v1/admin/policies/ticket-staff/versions/4/reject")
                .header("Authorization", bearer(valid()))).andExpect(status().isNoContent());
        verify(policyAdmin).reject("ticket-staff", 4, uid);

        mvc.perform(post("/api/v1/admin/policies/ticket-staff/versions/5/approve")
                .header("Authorization", bearer(tokenWithoutAuthTime())))
                .andExpect(status().isForbidden()).andExpect(jsonPath("$.code").value("IDN-4034"));
        verify(policyAdmin, never()).approve("ticket-staff", 5, uid);
    }

    @Test
    void policy_xem_ban_hien_hanh_chi_can_quyen() throws Exception {
        grant("identity.policy.manage");
        when(policyAdmin.current("ticket-customer")).thenReturn(
                new com.vsp.identity.policy.api.PolicyAdminApi.PolicyVersionView("ticket-customer", 3, "ACTIVE",
                        "version: 3", 2, uid, Instant.parse("2026-11-02T00:00:00Z"), null, null));
        mvc.perform(get("/api/v1/admin/policies/ticket-customer")
                .header("Authorization", bearer(tokenWithoutAuthTime())))
                .andExpect(status().isOk()).andExpect(jsonPath("$.version").value(3))
                .andExpect(jsonPath("$.yaml").value("version: 3"));
    }

    @Test
    void khoa_ky_thieu_quyen_bi_403_khong_xoay() throws Exception {
        grant("identity.policy.manage");
        mvc.perform(post("/api/v1/admin/signing-keys/rotate").header("Authorization", bearer(valid()))
                .contentType(MediaType.APPLICATION_JSON).content("{\"tenant\":\"ticket-staff\"}"))
                .andExpect(status().isForbidden()).andExpect(jsonPath("$.code").value("IDN-4031"));
        mvc.perform(get("/api/v1/admin/signing-keys/ticket-staff").header("Authorization", bearer(valid())))
                .andExpect(status().isForbidden());
        verify(signingKeys, never()).rotate(any(), any());
    }

    @Test
    void khoa_ky_xoay_truyen_nguoi_goi_va_can_xac_thuc_gan_day() throws Exception {
        grant("identity.key.rotate");
        mvc.perform(post("/api/v1/admin/signing-keys/rotate").header("Authorization", bearer(valid()))
                .contentType(MediaType.APPLICATION_JSON).content("{\"tenant\":\"ticket-staff\"}"))
                .andExpect(status().isCreated());
        verify(signingKeys).rotate("ticket-staff", uid);

        mvc.perform(post("/api/v1/admin/signing-keys/rotate").header("Authorization", bearer(tokenWithoutAuthTime()))
                .contentType(MediaType.APPLICATION_JSON).content("{\"tenant\":\"ticket-customer\"}"))
                .andExpect(status().isForbidden()).andExpect(jsonPath("$.code").value("IDN-4034"));
        verify(signingKeys, never()).rotate("ticket-customer", uid);
    }

    // ---- đăng nhập mật khẩu

    @Test
    void login_mat_khau_cong_khai() throws Exception {
        when(auth.loginWithPassword(any())).thenThrow(
                new com.vsp.identity.shared.kernel.DomainException(
                        com.vsp.identity.shared.kernel.IdentityError.INVALID_CREDENTIALS));
        mvc.perform(post("/api/v1/auth/login").contentType(MediaType.APPLICATION_JSON)
                .content("{\"phone\":\"0912345678\",\"password\":\"Mat-khau-dai-1\",\"channel\":\"APP\"}"))
                .andExpect(status().isUnauthorized()).andExpect(jsonPath("$.code").value("IDN-4011"));
    }

    @Test
    void doi_mat_khau_can_token() throws Exception {
        mvc.perform(org.springframework.test.web.servlet.request.MockMvcRequestBuilders.put("/api/v1/me/password")
                .contentType(MediaType.APPLICATION_JSON).content("{\"newPassword\":\"Mat-khau-dai-1\"}"))
                .andExpect(status().isUnauthorized());
    }

    @Test
    void doi_mat_khau_dung_sub_cua_token() throws Exception {
        mvc.perform(org.springframework.test.web.servlet.request.MockMvcRequestBuilders.put("/api/v1/me/password")
                .header("Authorization", bearer(valid())).contentType(MediaType.APPLICATION_JSON)
                .content("{\"currentPassword\":\"cu-cu-cu-cu-1\",\"newPassword\":\"Mat-khau-dai-1\"}"))
                .andExpect(status().isNoContent());
        verify(auth).changePassword(org.mockito.ArgumentMatchers.argThat(c -> c.userId().equals(uid)));
    }

    // ---- MFA và quên mật khẩu

    @Test
    void login_can_mfa_tra_202_kem_mfa_token() throws Exception {
        when(auth.loginWithPassword(any())).thenReturn(new com.vsp.identity.auth.api.AuthResult(uid, false, null,
                new com.vsp.identity.auth.api.MfaChallenge("tok", List.of("SMS"), Instant.now().plusSeconds(300))));
        mvc.perform(post("/api/v1/auth/login").contentType(MediaType.APPLICATION_JSON)
                .content("{\"phone\":\"0912345678\",\"password\":\"Mat-khau-dai-1\",\"channel\":\"APP\"}"))
                .andExpect(status().isAccepted()).andExpect(jsonPath("$.mfaRequired").value(true))
                .andExpect(jsonPath("$.mfaToken").value("tok")).andExpect(jsonPath("$.tokens").doesNotExist());
    }

    @Test
    void mfa_verify_va_quen_mat_khau_cong_khai() throws Exception {
        when(auth.verifyMfa(any())).thenReturn(new com.vsp.identity.auth.api.AuthResult(uid, false,
                com.vsp.identity.token.api.TokenPair.bearer("a", "r", 900)));
        mvc.perform(post("/api/v1/auth/mfa/verify").contentType(MediaType.APPLICATION_JSON)
                .content("{\"mfaToken\":\"tok\",\"otp\":\"123456\"}")).andExpect(status().isOk());

        when(auth.requestPasswordReset(any())).thenReturn(new OtpIssued(Instant.now().plusSeconds(300), 60));
        mvc.perform(post("/api/v1/auth/password/forgot").contentType(MediaType.APPLICATION_JSON)
                .content("{\"phone\":\"0912345678\"}")).andExpect(status().isOk());

        mvc.perform(post("/api/v1/auth/password/reset").contentType(MediaType.APPLICATION_JSON)
                .content("{\"phone\":\"0912345678\",\"otp\":\"123456\",\"newPassword\":\"Mat-khau-moi-22\"}"))
                .andExpect(status().isNoContent());
    }

    // ---- Mật khẩu nhân viên

    @Test
    void dang_nhap_mat_khau_nhan_vien_khong_can_token() throws Exception {
        when(staffPassword.login(any())).thenReturn(com.vsp.identity.token.api.TokenPair.bearer("a", "r", 900));
        mvc.perform(post("/backoffice/v1/auth/login").contentType(MediaType.APPLICATION_JSON)
                .header("X-Forwarded-For", "9.9.9.9").header("X-Request-Id", "req-1")
                .content("{\"employeeCode\":\"NV001\",\"password\":\"Mat-khau-dai-10\"}"))
                .andExpect(status().isOk()).andExpect(jsonPath("$.accessToken").value("a"));
        verify(staffPassword).login(org.mockito.ArgumentMatchers.argThat(c -> c.employeeCode().equals("NV001")
                && c.password().equals("Mat-khau-dai-10") && c.channel() == null && "9.9.9.9".equals(c.ipAddress())
                && "req-1".equals(c.requestId())));
    }

    @Test
    void dang_nhap_mat_khau_thieu_truong_tra_4222() throws Exception {
        mvc.perform(post("/backoffice/v1/auth/login").contentType(MediaType.APPLICATION_JSON).content("{}"))
                .andExpect(status().isUnprocessableEntity()).andExpect(jsonPath("$.code").value("IDN-4222"));
        verify(staffPassword, never()).login(any());
    }

    @Test
    void step_up_mat_khau_can_token() throws Exception {
        mvc.perform(post("/backoffice/v1/auth/step-up/password").contentType(MediaType.APPLICATION_JSON)
                .content("{\"password\":\"Mat-khau-dai-10\"}"))
                .andExpect(status().isUnauthorized()).andExpect(jsonPath("$.code").value("IDN-4010"));
        verify(staffPassword, never()).stepUp(any(), any(), any());
    }

    @Test
    void step_up_mat_khau_dung_token_nhan_vien() throws Exception {
        Instant now = Instant.now();
        String staff = token("ticket-staff", STAFF_ISS, "ticket-platform", now.minusSeconds(5), now.plusSeconds(900),
                keys.activeKey("ticket-staff"));
        when(staffPassword.stepUp(sid, uid, "Mat-khau-dai-10"))
                .thenReturn(com.vsp.identity.token.api.TokenPair.bearer("a2", "r2", 900));
        mvc.perform(post("/backoffice/v1/auth/step-up/password").header("Authorization", bearer(staff))
                .contentType(MediaType.APPLICATION_JSON).content("{\"password\":\"Mat-khau-dai-10\"}"))
                .andExpect(status().isOk()).andExpect(jsonPath("$.accessToken").value("a2"));
    }

    // ---- SSO nhân viên (công khai, bảo vệ bằng state/PKCE/chữ ký)

    @Test
    void sso_login_chuyen_huong_sang_idp() throws Exception {
        when(broker.beginLogin("BO")).thenReturn("https://sso.test/authorize?state=s");
        mvc.perform(get("/backoffice/v1/auth/sso/login?channel=BO")).andExpect(status().isFound())
                .andExpect(org.springframework.test.web.servlet.result.MockMvcResultMatchers.header()
                        .string("Location", "https://sso.test/authorize?state=s"));
    }

    @Test
    void sso_callback_thanh_cong_chuyen_ve_spa_kem_ma_mot_lan() throws Exception {
        when(broker.completeLogin("c1", "s1")).thenReturn("ma-mot-lan");
        mvc.perform(get("/backoffice/v1/auth/sso/callback?code=c1&state=s1")).andExpect(status().isFound())
                .andExpect(org.springframework.test.web.servlet.result.MockMvcResultMatchers.header()
                        .string("Location", org.hamcrest.Matchers.endsWith("?code=ma-mot-lan")));
    }

    @Test
    void sso_callback_loi_chuyen_ve_spa_kem_ma_loi_khong_lo_chi_tiet() throws Exception {
        when(broker.completeLogin(any(), any())).thenThrow(new com.vsp.identity.shared.kernel.DomainException(
                com.vsp.identity.shared.kernel.IdentityError.FORBIDDEN));
        mvc.perform(get("/backoffice/v1/auth/sso/callback?code=c1&state=s1")).andExpect(status().isFound())
                .andExpect(org.springframework.test.web.servlet.result.MockMvcResultMatchers.header()
                        .string("Location", org.hamcrest.Matchers.endsWith("?error=IDN-4031")));
        mvc.perform(get("/backoffice/v1/auth/sso/callback?error=access_denied")).andExpect(status().isFound())
                .andExpect(org.springframework.test.web.servlet.result.MockMvcResultMatchers.header()
                        .string("Location", org.hamcrest.Matchers.endsWith("?error=sso_denied")));
    }

    @Test
    void sso_exchange_va_back_channel_logout_cong_khai() throws Exception {
        when(broker.exchange("ma")).thenReturn(com.vsp.identity.token.api.TokenPair.bearer("a", "r", 900));
        mvc.perform(post("/backoffice/v1/auth/sso/exchange").contentType(MediaType.APPLICATION_JSON)
                .content("{\"code\":\"ma\"}")).andExpect(status().isOk()).andExpect(jsonPath("$.accessToken").value("a"));
        mvc.perform(post("/backoffice/v1/auth/sso/backchannel-logout")
                .contentType(MediaType.APPLICATION_FORM_URLENCODED).content("logout_token=abc")).andExpect(status().isOk());
        verify(broker).backchannelLogout("abc");
    }

    @Test
    void backchannel_logout_thieu_token_tra_401() throws Exception {
        // Như token rỗng: bộ kiểm logout_token ném UNAUTHENTICATED, không phải 422 thiếu tham số.
        doThrow(new com.vsp.identity.shared.kernel.DomainException(
                com.vsp.identity.shared.kernel.IdentityError.UNAUTHENTICATED))
                .when(broker).backchannelLogout(org.mockito.ArgumentMatchers.isNull());
        mvc.perform(post("/backoffice/v1/auth/sso/backchannel-logout")
                .contentType(MediaType.APPLICATION_FORM_URLENCODED).content(""))
                .andExpect(status().isUnauthorized()).andExpect(jsonPath("$.code").value("IDN-4010"));
    }

    // ---- /internal/v1/sessions/{sid}/revoke, /tokens/introspect, /users/{id}/authz-context (mTLS theo CN)

    @Test
    void thu_hoi_phien_noi_bo_cho_service_duoc_phep() throws Exception {
        mvc.perform(post("/internal/v1/sessions/" + sid + "/revoke").with(clientCert("CN=fraud")))
                .andExpect(status().isNoContent());
        verify(sessions).revoke(sid, "ADMIN");
    }

    @Test
    void thu_hoi_phien_noi_bo_service_khac_hoac_token_nguoi_dung_bi_chan() throws Exception {
        mvc.perform(post("/internal/v1/sessions/" + sid + "/revoke").with(clientCert("CN=customer")))
                .andExpect(status().isForbidden());
        mvc.perform(post("/internal/v1/sessions/" + sid + "/revoke").header("Authorization", bearer(valid())))
                .andExpect(status().isForbidden());
        mvc.perform(post("/internal/v1/sessions/" + sid + "/revoke")).andExpect(status().isUnauthorized());
        verify(sessions, never()).revoke(any(), any());
    }

    private org.springframework.test.web.servlet.ResultActions introspect(String token, String caller) throws Exception {
        return mvc.perform(post("/internal/v1/tokens/introspect").with(clientCert("CN=" + caller))
                .contentType(MediaType.APPLICATION_JSON).content("{\"token\":\"" + token + "\"}"));
    }

    @Test
    void introspect_token_hop_le_tra_active_va_claim() throws Exception {
        introspect(valid(), "api-gateway").andExpect(status().isOk())
                .andExpect(jsonPath("$.active").value(true))
                .andExpect(jsonPath("$.sub").value(uid.toString()))
                .andExpect(jsonPath("$.sid").value(sid.toString()))
                .andExpect(jsonPath("$.iss").value(CUSTOMER_ISS))
                .andExpect(jsonPath("$.exp").isNumber());
    }

    @Test
    void introspect_token_het_han_thu_hoi_sai_khoa_hoac_rac_tra_active_false() throws Exception {
        Instant now = Instant.now();
        String expired = token("ticket-customer", CUSTOMER_ISS, "ticket-platform", now.minusSeconds(2000),
                now.minusSeconds(1000), keys.activeKey("ticket-customer"));
        String wrongKey = token("ticket-customer", CUSTOMER_ISS, "ticket-platform", now.minusSeconds(5),
                now.plusSeconds(900), keys.activeKey("ticket-staff"));
        String unknownIssuer = token("x", "http://localhost/t/khong-co", "ticket-platform", now.minusSeconds(5),
                now.plusSeconds(900), keys.activeKey("ticket-customer"));
        for (String t : new String[] {expired, wrongKey, unknownIssuer, "rac"}) {
            introspect(t, "api-gateway").andExpect(status().isOk())
                    .andExpect(jsonPath("$.active").value(false)).andExpect(jsonPath("$.sub").doesNotExist());
        }
        when(sessions.isTokenRevoked(any(), any(), any())).thenReturn(true);
        introspect(valid(), "api-gateway").andExpect(jsonPath("$.active").value(false));
    }

    @Test
    void introspect_redis_loi_tra_503_khong_tra_active() throws Exception {
        when(sessions.isTokenRevoked(any(), any(), any())).thenThrow(new RedisConnectionFailureException("down"));
        introspect(valid(), "api-gateway").andExpect(status().isServiceUnavailable())
                .andExpect(jsonPath("$.code").value("IDN-5031"));
    }

    @Test
    void introspect_service_khong_duoc_phep_bi_chan() throws Exception {
        introspect(valid(), "customer").andExpect(status().isForbidden());
    }

    @Test
    void authz_context_cho_service_duoc_phep() throws Exception {
        when(rbac.authzContext(uid)).thenReturn(new com.vsp.identity.rbac.api.AuthzContextView(uid,
                List.of(new com.vsp.identity.rbac.api.AuthzContextView.RoleGrant("COUNTER_AGENT",
                        java.util.Set.of("ticket.booking.view"), java.util.Map.of("branchIds", List.of("HNI")), "ticket")),
                java.util.Set.of("ticket.booking.view"), java.util.Map.of("branchIds", List.of("HNI"))));

        mvc.perform(get("/internal/v1/users/" + uid + "/authz-context").with(clientCert("CN=booking")))
                .andExpect(status().isOk())
                .andExpect(jsonPath("$.roles[0].roleCode").value("COUNTER_AGENT"))
                .andExpect(jsonPath("$.roles[0].scope.branchIds[0]").value("HNI"))
                .andExpect(jsonPath("$.permissions[0]").value("ticket.booking.view"))
                .andExpect(org.springframework.test.web.servlet.result.MockMvcResultMatchers.header()
                        .string("Cache-Control", org.hamcrest.Matchers.containsString("no-store")));
    }

    @Test
    void authz_context_service_khong_duoc_phep_bi_chan() throws Exception {
        mvc.perform(get("/internal/v1/users/" + uid + "/authz-context").with(clientCert("CN=customer")))
                .andExpect(status().isForbidden());
        verify(rbac, never()).authzContext(any());
    }

    // ---- /api/v1/me/identifiers

    private String tokenWithAuthTime(Instant authTime) throws Exception {
        Instant now = Instant.now();
        JWTClaimsSet claims = new JWTClaimsSet.Builder().issuer(CUSTOMER_ISS).subject(uid.toString())
                .audience("ticket-platform").jwtID("jti-2").issueTime(Date.from(now.minusSeconds(5)))
                .expirationTime(Date.from(now.plusSeconds(900))).claim("sid", sid.toString()).claim("chn", "APP")
                .claim("acr", "1").claim("auth_time", authTime.getEpochSecond()).build();
        var key = keys.activeKey("ticket-customer");
        SignedJWT jwt = new SignedJWT(new JWSHeader.Builder(JWSAlgorithm.ES256).keyID(key.getKeyID())
                .type(JOSEObjectType.JWT).build(), claims);
        jwt.sign(new ECDSASigner(key));
        return jwt.serialize();
    }

    @Test
    void doi_dinh_danh_can_dang_nhap() throws Exception {
        mvc.perform(post("/api/v1/me/identifiers/otp").contentType(MediaType.APPLICATION_JSON)
                .content("{\"type\":\"PHONE\",\"value\":\"0987654321\"}")).andExpect(status().isUnauthorized());
        verify(identifierChange, never()).requestOtp(any(), any(), any(), any());
    }

    @Test
    void doi_dinh_danh_truyen_sub_va_auth_time_cua_token() throws Exception {
        Instant authTime = Instant.ofEpochSecond(Instant.now().getEpochSecond() - 60);
        when(identifierChange.requestOtp(any(), any(), any(), any())).thenReturn(
                new com.vsp.identity.mfa.api.OtpIssued(Instant.now().plusSeconds(300), 60));

        mvc.perform(post("/api/v1/me/identifiers/otp").header("Authorization", bearer(tokenWithAuthTime(authTime)))
                        .contentType(MediaType.APPLICATION_JSON)
                        .content("{\"type\":\"EMAIL\",\"value\":\"khach@example.com\"}"))
                .andExpect(status().isOk()).andExpect(jsonPath("$.resendAfterSeconds").value(60));
        verify(identifierChange).requestOtp(uid, authTime, com.vsp.identity.account.api.ContactType.EMAIL,
                "khach@example.com");

        mvc.perform(post("/api/v1/me/identifiers").header("Authorization", bearer(tokenWithAuthTime(authTime)))
                        .contentType(MediaType.APPLICATION_JSON)
                        .content("{\"type\":\"EMAIL\",\"value\":\"khach@example.com\",\"otp\":\"123456\"}"))
                .andExpect(status().isNoContent());
        verify(identifierChange).change(uid, authTime, com.vsp.identity.account.api.ContactType.EMAIL,
                "khach@example.com", "123456");
    }

    @Test
    void doi_dinh_danh_khi_dang_nhap_da_lau_tra_403_idn_4034() throws Exception {
        when(identifierChange.requestOtp(any(), any(), any(), any())).thenThrow(
                new com.vsp.identity.shared.kernel.DomainException(
                        com.vsp.identity.shared.kernel.IdentityError.REAUTH_REQUIRED));

        mvc.perform(post("/api/v1/me/identifiers/otp").header("Authorization", bearer(tokenWithoutAuthTime()))
                        .contentType(MediaType.APPLICATION_JSON)
                        .content("{\"type\":\"PHONE\",\"value\":\"0987654321\"}"))
                .andExpect(status().isForbidden()).andExpect(jsonPath("$.code").value("IDN-4034"));
        // Token không có auth_time: truyền null để use case từ chối.
        verify(identifierChange).requestOtp(uid, null, com.vsp.identity.account.api.ContactType.PHONE,
                "0987654321");
    }

    @Test
    void loai_dinh_danh_la_bi_tu_choi() throws Exception {
        mvc.perform(post("/api/v1/me/identifiers/otp").header("Authorization", bearer(valid()))
                        .contentType(MediaType.APPLICATION_JSON)
                        .content("{\"type\":\"USERNAME\",\"value\":\"abc\"}"))
                .andExpect(status().isUnprocessableEntity()).andExpect(jsonPath("$.code").value("IDN-4222"));
        verify(identifierChange, never()).requestOtp(any(), any(), any(), any());
    }

    @Test
    void body_khong_phai_json_hoac_id_sai_kieu_tra_422_khong_phai_500() throws Exception {
        mvc.perform(post("/api/v1/auth/otp/send").contentType(MediaType.APPLICATION_JSON).content("{khong-phai-json"))
                .andExpect(status().isUnprocessableEntity()).andExpect(jsonPath("$.code").value("IDN-4222"));
        mvc.perform(delete("/api/v1/me/sessions/khong-phai-uuid").header("Authorization", bearer(valid())))
                .andExpect(status().isUnprocessableEntity()).andExpect(jsonPath("$.code").value("IDN-4222"));
    }

    // ---- quyền theo application (spec 5.2, 5.3)

    @Test
    void app_access_gan_vai_tro_goi_kiem_pham_vi() throws Exception {
        grant(AppAccessApi.APP_GRANT);
        UUID target = UUID.randomUUID();
        when(rbac.assign(any())).thenReturn(new AssignmentOutcome(true, null));

        mvc.perform(put("/api/v1/admin/users/" + target + "/roles").header("Authorization", bearer(valid()))
                        .contentType(MediaType.APPLICATION_JSON).content("{\"roleCode\":\"NOTIFICATION_EDITOR\"}"))
                .andExpect(status().isOk()).andExpect(jsonPath("$.active").value(true));
        var order = inOrder(appAccess, rbac);
        order.verify(appAccess).requireForRole(uid, "ticket-staff", "NOTIFICATION_EDITOR", target,
                AppAccessApi.Action.GRANT);
        order.verify(rbac).assign(any());
    }

    @Test
    void app_access_ngoai_pham_vi_tra_403() throws Exception {
        grant(AppAccessApi.APP_GRANT);
        UUID target = UUID.randomUUID();
        doThrow(new DomainException(IdentityError.FORBIDDEN)).when(appAccess)
                .requireForRole(any(), any(), any(), any(), any());

        mvc.perform(put("/api/v1/admin/users/" + target + "/roles").header("Authorization", bearer(valid()))
                        .contentType(MediaType.APPLICATION_JSON).content("{\"roleCode\":\"TICKET_ADMIN\"}"))
                .andExpect(status().isForbidden()).andExpect(jsonPath("$.code").value("IDN-4031"));
        mvc.perform(delete("/api/v1/admin/users/" + target + "/roles/TICKET_ADMIN")
                        .header("Authorization", bearer(valid())))
                .andExpect(status().isForbidden()).andExpect(jsonPath("$.code").value("IDN-4031"));
        verify(rbac, never()).assign(any());
        verify(rbac, never()).revoke(any(), any(), any(), any());
    }

    @Test
    void app_access_thu_hoi_goi_kiem_revoke() throws Exception {
        grant(AppAccessApi.APP_GRANT);
        UUID target = UUID.randomUUID();

        mvc.perform(delete("/api/v1/admin/users/" + target + "/roles/NOTIFICATION_EDITOR")
                .header("Authorization", bearer(valid()))).andExpect(status().isNoContent());
        var order = inOrder(appAccess, rbac);
        order.verify(appAccess).requireForRole(uid, "ticket-staff", "NOTIFICATION_EDITOR", target,
                AppAccessApi.Action.REVOKE);
        order.verify(rbac).revoke("ticket-staff", target, "NOTIFICATION_EDITOR", uid);
        verify(appAccess, never()).requireForRole(any(), any(), any(), any(), eq(AppAccessApi.Action.GRANT));
    }

    @Test
    void app_access_duyet_va_tu_choi_goi_kiem_yeu_cau() throws Exception {
        grant(AppAccessApi.APP_APPROVE);
        UUID approveId = UUID.randomUUID();
        UUID rejectId = UUID.randomUUID();
        doThrow(new DomainException(IdentityError.FORBIDDEN)).when(appAccess)
                .requireForRequest(uid, rejectId, AppAccessApi.Action.REJECT);

        mvc.perform(post("/api/v1/admin/role-assignments/" + approveId + "/approve")
                .header("Authorization", bearer(valid()))).andExpect(status().isNoContent());
        mvc.perform(post("/api/v1/admin/role-assignments/" + rejectId + "/reject")
                        .header("Authorization", bearer(valid())))
                .andExpect(status().isForbidden()).andExpect(jsonPath("$.code").value("IDN-4031"));
        var order = inOrder(appAccess, rbac);
        order.verify(appAccess).requireForRequest(uid, approveId, AppAccessApi.Action.APPROVE);
        order.verify(rbac).approve(approveId, uid);
        verify(appAccess).requireForRequest(uid, rejectId, AppAccessApi.Action.REJECT);
        verify(appAccess, never()).requireForRequest(any(), eq(rejectId), eq(AppAccessApi.Action.APPROVE));
        verify(rbac, never()).reject(any(), any());
    }

    @Test
    void app_access_ra_soat_goi_kiem_approve() throws Exception {
        grant(AppAccessApi.APP_APPROVE);
        UUID target = UUID.randomUUID();

        mvc.perform(post("/api/v1/admin/users/" + target + "/roles/NOTIFICATION_ADMIN/recertify")
                .header("Authorization", bearer(valid()))).andExpect(status().isNoContent());
        var order = inOrder(appAccess, rbac);
        order.verify(appAccess).requireForRole(uid, "ticket-staff", "NOTIFICATION_ADMIN", target,
                AppAccessApi.Action.APPROVE);
        order.verify(rbac).recertify("ticket-staff", target, "NOTIFICATION_ADMIN", uid);
    }

    @Test
    void staff_view_tim_duoc_nhan_vien_nhung_khong_tao_duoc() throws Exception {
        grant(AppAccessApi.STAFF_VIEW);
        when(directory.search(any(), any(), anyInt(), anyInt()))
                .thenReturn(new com.vsp.identity.staffbroker.api.StaffDirectoryApi.StaffPage(List.of(), 0, 0, 20));

        mvc.perform(get("/api/v1/admin/users?q=van").header("Authorization", bearer(valid())))
                .andExpect(status().isOk());
        mvc.perform(post("/api/v1/admin/users").header("Authorization", bearer(valid()))
                        .contentType(MediaType.APPLICATION_JSON)
                        .content("{\"employeeCode\":\"NV001\",\"displayName\":\"A\"}"))
                .andExpect(status().isForbidden()).andExpect(jsonPath("$.code").value("IDN-4031"));
        verify(directory, never()).provision(any());
    }

    private static com.vsp.identity.shared.port.StaffRefPort.StaffRef ref(UUID id, String code, String name) {
        return new com.vsp.identity.shared.port.StaffRefPort.StaffRef(id, code, name);
    }

    private AssignmentRequestView decided(UUID user, UUID requester, UUID approver, String app, String status) {
        Instant now = Instant.now();
        return new AssignmentRequestView(UUID.randomUUID(), user, "NOTIFICATION_ADMIN", Map.of(), requester, now, app,
                status, "Quản trị Notification", true, "Phụ trách SMS", approver, now);
    }

    @Test
    void hang_cho_tra_ten_nhan_vien_va_no_store() throws Exception {
        grant(AppAccessApi.GLOBAL_APPROVE);
        UUID user = UUID.randomUUID();
        UUID requester = UUID.randomUUID();
        when(appAccess.applications(uid, AppAccessApi.Action.APPROVE)).thenReturn(Set.of("notification"));
        when(rbac.requests(eq("ticket-staff"), any())).thenReturn(List.of(decided(user, requester, null, "notification",
                "PENDING")));
        when(staffRefs.refs(any())).thenReturn(Map.of(user, ref(user, "NV001", "Nguyễn Văn A"),
                requester, ref(requester, "NV002", "Trần B")));

        mvc.perform(get("/api/v1/admin/role-assignments").header("Authorization", bearer(valid())))
                .andExpect(status().isOk())
                .andExpect(org.springframework.test.web.servlet.result.MockMvcResultMatchers.header()
                        .string("Cache-Control", org.hamcrest.Matchers.containsString("no-store")))
                .andExpect(jsonPath("$[0].user.displayName").value("Nguyễn Văn A"))
                .andExpect(jsonPath("$[0].requester.employeeCode").value("NV002"))
                .andExpect(jsonPath("$[0].requestedBy").value(requester.toString()))
                .andExpect(jsonPath("$[0].userId").value(user.toString()))
                .andExpect(jsonPath("$[0].roleNameVi").value("Quản trị Notification"))
                .andExpect(jsonPath("$[0].reason").value("Phụ trách SMS"))
                .andExpect(jsonPath("$[0].approver").doesNotExist());
        verify(staffRefs, org.mockito.Mockito.times(1)).refs(any());
        verify(rbac).requests(eq("ticket-staff"), eq(new com.vsp.identity.rbac.api.RequestQuery("PENDING", null, null,
                Set.of("notification"))));
    }

    @Test
    void user_admin_xem_lich_su_khong_xem_hang_cho() throws Exception {
        grant(AppAccessApi.GLOBAL_GRANT);
        UUID target = UUID.randomUUID();
        when(appAccess.applications(uid, AppAccessApi.Action.GRANT)).thenReturn(Set.of("notification"));
        when(rbac.requests(eq("ticket-staff"), any())).thenReturn(List.of(
                decided(target, uid, UUID.randomUUID(), "notification", "APPROVED")));

        mvc.perform(get("/api/v1/admin/role-assignments?status=APPROVED&userId=" + target + "&limit=20")
                        .header("Authorization", bearer(valid())))
                .andExpect(status().isOk()).andExpect(jsonPath("$[0].status").value("APPROVED"));
        verify(rbac).requests("ticket-staff", new com.vsp.identity.rbac.api.RequestQuery("APPROVED", target, 20,
                Set.of("notification")));
        mvc.perform(get("/api/v1/admin/role-assignments?status=PENDING").header("Authorization", bearer(valid())))
                .andExpect(status().isForbidden());
        mvc.perform(get("/api/v1/admin/role-assignments").header("Authorization", bearer(valid())))
                .andExpect(status().isForbidden());
    }

    @Test
    void lich_su_chi_tra_app_nguoi_goi_gan_hoac_duyet() throws Exception {
        grant(AppAccessApi.APP_GRANT, AppAccessApi.APP_APPROVE);
        when(appAccess.applications(uid, AppAccessApi.Action.GRANT)).thenReturn(Set.of("notification"));
        when(appAccess.applications(uid, AppAccessApi.Action.APPROVE)).thenReturn(Set.of("file"));
        when(rbac.requests(eq("ticket-staff"), any())).thenReturn(List.of(
                decided(UUID.randomUUID(), UUID.randomUUID(), UUID.randomUUID(), "notification", "REJECTED"),
                decided(UUID.randomUUID(), UUID.randomUUID(), UUID.randomUUID(), "file", "REJECTED"),
                decided(UUID.randomUUID(), UUID.randomUUID(), UUID.randomUUID(), "ticket", "REJECTED")));

        mvc.perform(get("/api/v1/admin/role-assignments?status=REJECTED").header("Authorization", bearer(valid())))
                .andExpect(status().isOk()).andExpect(jsonPath("$.length()").value(2));
    }

    @Test
    void ra_soat_tra_ten_va_nguoi_cap() throws Exception {
        grant(AppAccessApi.GLOBAL_APPROVE);
        UUID user = UUID.randomUUID();
        UUID granter = UUID.randomUUID();
        Instant now = Instant.now();
        when(appAccess.applications(uid, AppAccessApi.Action.APPROVE)).thenReturn(Set.of("notification"));
        when(rbac.recertificationDue(eq("ticket-staff"), any(), anyInt())).thenReturn(List.of(
                new RecertificationDueView(user, "NOTIFICATION_ADMIN", Map.of(), now, now, "notification", now, granter)));
        when(rbac.listRoles("ticket-staff")).thenReturn(List.of(new RoleView("NOTIFICATION_ADMIN", true, List.of(),
                Set.of(), "notification", "Quản trị Notification", Map.of())));
        when(staffRefs.refs(any())).thenReturn(Map.of(user, ref(user, "NV001", "A"), granter, ref(granter, "NV009", "B")));

        mvc.perform(get("/api/v1/admin/role-recertifications").header("Authorization", bearer(valid())))
                .andExpect(status().isOk())
                .andExpect(org.springframework.test.web.servlet.result.MockMvcResultMatchers.header()
                        .string("Cache-Control", org.hamcrest.Matchers.containsString("no-store")))
                .andExpect(jsonPath("$[0].user.employeeCode").value("NV001"))
                .andExpect(jsonPath("$[0].grantedBy.displayName").value("B"))
                .andExpect(jsonPath("$[0].roleNameVi").value("Quản trị Notification"))
                .andExpect(jsonPath("$[0].lastReviewedAt").exists());
    }

    @Test
    void ma_tran_tra_name_vi_va_mo_ta() throws Exception {
        grant(AppAccessApi.GLOBAL_GRANT);
        when(appAccess.applications(uid, AppAccessApi.Action.GRANT)).thenReturn(Set.of("ticket"));
        when(rbac.listRoles("ticket-staff")).thenReturn(List.of(new RoleView("OPS_STAFF", false, List.of(),
                Set.of("ticket.booking.view"), "ticket", "Nhân viên điều hành",
                Map.of("ticket.booking.view", "Xem đặt chỗ"))));
        mvc.perform(get("/api/v1/admin/role-matrix").header("Authorization", bearer(valid())))
                .andExpect(status().isOk()).andExpect(jsonPath("$[0].nameVi").value("Nhân viên điều hành"))
                .andExpect(jsonPath("$[0].permissionDescriptions['ticket.booking.view']").value("Xem đặt chỗ"))
                .andExpect(jsonPath("$[0].permissions[0]").value("ticket.booking.view"));
    }

    private com.vsp.identity.staffbroker.api.StaffDirectoryApi.StaffDetail detail(UUID id) {
        return new com.vsp.identity.staffbroker.api.StaffDirectoryApi.StaffDetail(id, "NV001", "Nguyễn Văn A",
                "OPS", "ACTIVE", null, null, Instant.now(), Instant.now(), true, List.of(), List.of());
    }

    @Test
    void chi_tiet_can_user_manage_va_no_store() throws Exception {
        UUID target = UUID.randomUUID();
        when(directory.detail(target)).thenReturn(detail(target));
        grant(AppAccessApi.STAFF_VIEW);
        mvc.perform(get("/api/v1/admin/users/" + target).header("Authorization", bearer(valid())))
                .andExpect(status().isForbidden());
        grant("identity.user.manage");
        mvc.perform(get("/api/v1/admin/users/" + target).header("Authorization", bearer(loggedInMinutesAgo(60))))
                .andExpect(status().isOk()).andExpect(jsonPath("$.displayName").value("Nguyễn Văn A"))
                .andExpect(jsonPath("$.ssoLinked").value(true))
                .andExpect(org.springframework.test.web.servlet.result.MockMvcResultMatchers.header()
                        .string("Cache-Control", org.hamcrest.Matchers.containsString("no-store")));
    }

    @Test
    void chi_tiet_tai_khoan_khach_404() throws Exception {
        grant("identity.user.manage");
        mvc.perform(get("/api/v1/admin/users/" + customerTarget()).header("Authorization", bearer(valid())))
                .andExpect(status().isNotFound());
        verify(directory, never()).detail(any());
    }

    @Test
    void phien_nhan_vien_khong_tra_ip() throws Exception {
        grant("identity.user.manage");
        UUID target = UUID.randomUUID();
        UUID session = UUID.randomUUID();
        when(sessions.listActive(target)).thenReturn(List.of(view(session, target, Instant.now())));
        mvc.perform(get("/api/v1/admin/users/" + target + "/sessions").header("Authorization", bearer(valid())))
                .andExpect(status().isOk()).andExpect(jsonPath("$[0].sessionId").value(session.toString()))
                .andExpect(jsonPath("$[0].channel").value("APP"))
                .andExpect(jsonPath("$[0].authMethods[0]").value("otp"))
                .andExpect(jsonPath("$[0].deviceRef").value("dev-1"))
                .andExpect(jsonPath("$[0].ip").doesNotExist())
                .andExpect(jsonPath("$[0].userAgent").doesNotExist())
                .andExpect(jsonPath("$[0].userId").doesNotExist())
                .andExpect(org.springframework.test.web.servlet.result.MockMvcResultMatchers.header()
                        .string("Cache-Control", org.hamcrest.Matchers.containsString("no-store")));
    }

    @Test
    void thu_hoi_phien_cua_nguoi_khac_404() throws Exception {
        grant("identity.user.manage");
        UUID target = UUID.randomUUID();
        UUID session = UUID.randomUUID();
        when(sessions.findActive(session)).thenReturn(Optional.of(view(session, UUID.randomUUID(), Instant.now())));
        mvc.perform(delete("/api/v1/admin/users/" + target + "/sessions/" + session)
                .header("Authorization", bearer(valid()))).andExpect(status().isNotFound());
        verify(sessions, never()).revoke(any(), any());
    }

    @Test
    void thu_hoi_phien_dung_nguoi_va_phien_da_thu_hoi_204() throws Exception {
        grant("identity.user.manage");
        UUID target = UUID.randomUUID();
        UUID session = UUID.randomUUID();
        UUID gone = UUID.randomUUID();
        when(sessions.findActive(session)).thenReturn(Optional.of(view(session, target, Instant.now())));
        when(sessions.findActive(gone)).thenReturn(Optional.empty());
        mvc.perform(delete("/api/v1/admin/users/" + target + "/sessions/" + session)
                .header("Authorization", bearer(valid()))).andExpect(status().isNoContent());
        verify(sessions).revoke(session, "ADMIN");
        mvc.perform(delete("/api/v1/admin/users/" + target + "/sessions/" + gone)
                .header("Authorization", bearer(valid()))).andExpect(status().isNoContent());
        verify(sessions, never()).revoke(eq(gone), any());
    }

    @Test
    void thu_hoi_phien_can_step_up() throws Exception {
        grant("identity.user.manage");
        UUID target = UUID.randomUUID();
        mvc.perform(delete("/api/v1/admin/users/" + target + "/sessions/" + UUID.randomUUID())
                        .header("Authorization", bearer(loggedInMinutesAgo(30))))
                .andExpect(status().isForbidden()).andExpect(jsonPath("$.code").value("IDN-4034"));
        mvc.perform(delete("/api/v1/admin/users/" + target + "/sessions").header("Authorization", bearer(loggedInMinutesAgo(30))))
                .andExpect(jsonPath("$.code").value("IDN-4034"));
        verify(sessions, never()).revokeAll(any(), any());
    }

    @Test
    void thu_hoi_moi_phien_goi_revoke_all_ly_do_admin() throws Exception {
        grant("identity.user.manage");
        UUID target = UUID.randomUUID();
        mvc.perform(delete("/api/v1/admin/users/" + target + "/sessions").header("Authorization", bearer(valid())))
                .andExpect(status().isNoContent());
        verify(sessions).revokeAll(target, "ADMIN");
        verify(accounts, never()).disable(any(), any(), any(), any());
    }

    @Test
    void phien_tai_khoan_khach_404_va_can_quyen() throws Exception {
        grant("identity.user.manage");
        UUID customer = customerTarget();
        mvc.perform(get("/api/v1/admin/users/" + customer + "/sessions").header("Authorization", bearer(valid())))
                .andExpect(status().isNotFound());
        mvc.perform(delete("/api/v1/admin/users/" + customer + "/sessions").header("Authorization", bearer(valid())))
                .andExpect(status().isNotFound());
        verify(sessions, never()).revokeAll(any(), any());
        grant(AppAccessApi.STAFF_VIEW);
        mvc.perform(get("/api/v1/admin/users/" + UUID.randomUUID() + "/sessions").header("Authorization", bearer(valid())))
                .andExpect(status().isForbidden());
    }

    @Test
    void danh_ba_nhan_tham_so_loc() throws Exception {
        grant("identity.user.manage");
        when(directory.search(any(), any(), anyInt(), anyInt()))
                .thenReturn(new com.vsp.identity.staffbroker.api.StaffDirectoryApi.StaffPage(List.of(), 0, 0, 20));
        mvc.perform(get("/api/v1/admin/users?q=van&status=ACTIVE&roleCode=X&ssoLinked=false")
                .header("Authorization", bearer(valid()))).andExpect(status().isOk());
        verify(directory).search(eq("van"),
                eq(new com.vsp.identity.staffbroker.api.StaffDirectoryApi.StaffFilter("ACTIVE", "X", null, false)),
                eq(0), eq(20));
    }

    @Test
    void user_admin_xem_duoc_khong_sua_duoc_ma_quyen() throws Exception {
        grant(AppAccessApi.GLOBAL_GRANT);
        when(appAccess.applications(uid, AppAccessApi.Action.GRANT)).thenReturn(Set.of("ticket", "identity"));
        when(roleCatalog.permissions(null)).thenReturn(List.of(
                new com.vsp.identity.rbac.api.PermissionView("ticket.trip.view", "ticket", "Xem", 1, true),
                new com.vsp.identity.rbac.api.PermissionView("file.asset.view", "file", "Xem file", 1, true)));
        mvc.perform(get("/api/v1/admin/permissions").header("Authorization", bearer(valid())))
                .andExpect(status().isOk()).andExpect(jsonPath("$.length()").value(1))
                .andExpect(jsonPath("$[0].code").value("ticket.trip.view"));
        mvc.perform(post("/api/v1/admin/permissions").header("Authorization", bearer(valid()))
                        .contentType(MediaType.APPLICATION_JSON)
                        .content("{\"code\":\"ticket.trip.export\",\"descriptionVi\":\"Xuất\"}"))
                .andExpect(status().isForbidden());
        verify(roleCatalog, never()).createPermission(any(), any(), any());
    }

    @Test
    void role_manage_thay_moi_ma_quyen_va_them_duoc() throws Exception {
        grant("identity.role.manage");
        when(roleCatalog.permissions("file")).thenReturn(List.of(
                new com.vsp.identity.rbac.api.PermissionView("file.asset.view", "file", "Xem file", 1, true)));
        mvc.perform(get("/api/v1/admin/permissions?app=file").header("Authorization", bearer(valid())))
                .andExpect(status().isOk()).andExpect(jsonPath("$.length()").value(1));
        when(roleCatalog.createPermission("ticket.trip.export", "Xuất", uid)).thenReturn(
                new com.vsp.identity.rbac.api.PermissionView("ticket.trip.export", "ticket", "Xuất", 0, true));
        mvc.perform(post("/api/v1/admin/permissions").header("Authorization", bearer(valid()))
                        .contentType(MediaType.APPLICATION_JSON)
                        .content("{\"code\":\"ticket.trip.export\",\"descriptionVi\":\"Xuất\"}"))
                .andExpect(status().isCreated()).andExpect(jsonPath("$.code").value("ticket.trip.export"));
        mvc.perform(org.springframework.test.web.servlet.request.MockMvcRequestBuilders
                        .patch("/api/v1/admin/permissions/ticket.trip.export").header("Authorization", bearer(valid()))
                        .contentType(MediaType.APPLICATION_JSON).content("{\"descriptionVi\":\"Xuất file\"}"))
                .andExpect(status().isOk());
        verify(roleCatalog).updatePermission("ticket.trip.export", "Xuất file", uid);
        mvc.perform(delete("/api/v1/admin/permissions/ticket.trip.export").header("Authorization", bearer(valid())))
                .andExpect(status().isNoContent());
        verify(roleCatalog).deletePermission("ticket.trip.export", uid);
    }

    @Test
    void them_ma_quyen_can_step_up() throws Exception {
        grant("identity.role.manage");
        mvc.perform(post("/api/v1/admin/permissions").header("Authorization", bearer(loggedInMinutesAgo(30)))
                        .contentType(MediaType.APPLICATION_JSON)
                        .content("{\"code\":\"ticket.trip.export\",\"descriptionVi\":\"Xuất\"}"))
                .andExpect(status().isForbidden()).andExpect(jsonPath("$.code").value("IDN-4034"));
        mvc.perform(delete("/api/v1/admin/permissions/ticket.trip.export")
                        .header("Authorization", bearer(loggedInMinutesAgo(30))))
                .andExpect(jsonPath("$.code").value("IDN-4034"));
        verify(roleCatalog, never()).deletePermission(any(), any());
    }

    @Test
    void ma_quyen_dang_dung_tra_4093() throws Exception {
        grant("identity.role.manage");
        doThrow(new DomainException(IdentityError.IN_USE)).when(roleCatalog).deletePermission(any(), any());
        mvc.perform(delete("/api/v1/admin/permissions/ticket.trip.view").header("Authorization", bearer(valid())))
                .andExpect(status().isConflict()).andExpect(jsonPath("$.code").value("IDN-4093"));
    }

    private com.vsp.identity.rbac.api.RoleDetailView roleDetail(String code, String app) {
        return new com.vsp.identity.rbac.api.RoleDetailView(code, "Tên", app, false, List.of(), Map.of(), "ACTIVE",
                0, true, 3, Instant.now());
    }

    @Test
    void tao_vai_tro_can_role_manage_va_step_up() throws Exception {
        String body = "{\"code\":\"TRIP_EDITOR\",\"nameVi\":\"Sửa chuyến\",\"application\":\"ticket\","
                + "\"sensitive\":false,\"requiredScopeKeys\":[],\"permissions\":[\"ticket.trip.view\"]}";
        grant(AppAccessApi.GLOBAL_GRANT);
        mvc.perform(post("/api/v1/admin/roles").header("Authorization", bearer(valid()))
                .contentType(MediaType.APPLICATION_JSON).content(body)).andExpect(status().isForbidden());
        grant("identity.role.manage");
        mvc.perform(post("/api/v1/admin/roles").header("Authorization", bearer(loggedInMinutesAgo(30)))
                        .contentType(MediaType.APPLICATION_JSON).content(body))
                .andExpect(jsonPath("$.code").value("IDN-4034"));
        verify(roleCatalog, never()).createRole(any(), any(), any(), any(), any());
        when(roleCatalog.createRole(eq("ticket-staff"), eq("TRIP_EDITOR"), eq("ticket"), any(), eq(uid)))
                .thenReturn(roleDetail("TRIP_EDITOR", "ticket"));
        mvc.perform(post("/api/v1/admin/roles").header("Authorization", bearer(valid()))
                        .contentType(MediaType.APPLICATION_JSON).content(body))
                .andExpect(status().isCreated()).andExpect(jsonPath("$.code").value("TRIP_EDITOR"));
        verify(roleCatalog).createRole(eq("ticket-staff"), eq("TRIP_EDITOR"), eq("ticket"),
                eq(new com.vsp.identity.rbac.api.RoleDraft("Sửa chuyến", false, List.of(),
                        Set.of("ticket.trip.view"))), eq(uid));
    }

    @Test
    void sua_vai_tro_truyen_expected_version_va_luu_tru() throws Exception {
        grant("identity.role.manage");
        when(roleCatalog.updateRole(any(), any(), any(), org.mockito.ArgumentMatchers.anyLong(), any()))
                .thenReturn(roleDetail("OPS", "ticket"));
        mvc.perform(put("/api/v1/admin/roles/OPS").header("Authorization", bearer(valid()))
                        .contentType(MediaType.APPLICATION_JSON)
                        .content("{\"nameVi\":\"OPS\",\"sensitive\":true,\"requiredScopeKeys\":[\"branchIds\"],"
                                + "\"permissions\":[],\"expectedVersion\":3}"))
                .andExpect(status().isOk());
        verify(roleCatalog).updateRole("ticket-staff", "OPS",
                new com.vsp.identity.rbac.api.RoleDraft("OPS", true, List.of("branchIds"), Set.of()), 3L, uid);
        mvc.perform(put("/api/v1/admin/roles/OPS").header("Authorization", bearer(valid()))
                        .contentType(MediaType.APPLICATION_JSON).content("{\"nameVi\":\"OPS\",\"permissions\":[]}"))
                .andExpect(status().isUnprocessableEntity());
        mvc.perform(post("/api/v1/admin/roles/OPS/archive").header("Authorization", bearer(valid())))
                .andExpect(status().isNoContent());
        verify(roleCatalog).archiveRole("ticket-staff", "OPS", uid);
    }

    @Test
    void danh_sach_vai_tro_loc_theo_app_nguoi_goi() throws Exception {
        grant(AppAccessApi.APP_GRANT);
        when(appAccess.applications(uid, AppAccessApi.Action.GRANT)).thenReturn(Set.of("notification"));
        when(roleCatalog.roles("ticket-staff", null, false)).thenReturn(List.of(roleDetail("OPS", "ticket"),
                roleDetail("NOTI", "notification")));
        mvc.perform(get("/api/v1/admin/roles").header("Authorization", bearer(valid())))
                .andExpect(status().isOk()).andExpect(jsonPath("$.length()").value(1))
                .andExpect(jsonPath("$[0].code").value("NOTI"));
        when(roleCatalog.role("ticket-staff", "OPS")).thenReturn(roleDetail("OPS", "ticket"));
        mvc.perform(get("/api/v1/admin/roles/OPS").header("Authorization", bearer(valid())))
                .andExpect(status().isNotFound());
    }

    @Test
    void vo_hieu_nguoi_quan_tri_cuoi_cung_tra_4093() throws Exception {
        grant("identity.user.manage");
        UUID target = UUID.randomUUID();
        doThrow(new DomainException(IdentityError.IN_USE)).when(rbac).ensureNotLastManager("ticket-staff", target);
        mvc.perform(post("/api/v1/admin/users/" + target + "/disable").header("Authorization", bearer(valid()))
                        .contentType(MediaType.APPLICATION_JSON).content("{\"reason\":\"X\"}"))
                .andExpect(status().isConflict()).andExpect(jsonPath("$.code").value("IDN-4093"));
        verify(accounts, never()).disable(any(), any(), any(), any());
    }

    @Test
    void hang_cho_duyet_loc_theo_application() throws Exception {
        grant(AppAccessApi.APP_APPROVE);
        Instant now = Instant.now();
        when(rbac.requests(eq("ticket-staff"), any())).thenReturn(List.of(
                new AssignmentRequestView(UUID.randomUUID(), UUID.randomUUID(), "NOTIFICATION_ADMIN",
                        Map.of(), UUID.randomUUID(), now, "notification"),
                new AssignmentRequestView(UUID.randomUUID(), UUID.randomUUID(), "TICKET_ADMIN",
                        Map.of(), UUID.randomUUID(), now, "ticket")));
        when(rbac.recertificationDue(eq("ticket-staff"), any(), anyInt()))
                .thenReturn(List.of(
                        new RecertificationDueView(UUID.randomUUID(), "TICKET_ADMIN", Map.of(), now, now,
                                "ticket"),
                        new RecertificationDueView(UUID.randomUUID(), "NOTIFICATION_ADMIN", Map.of(), now,
                                now, "notification")));
        when(appAccess.applications(uid, AppAccessApi.Action.APPROVE)).thenReturn(Set.of("notification"));

        mvc.perform(get("/api/v1/admin/role-assignments").header("Authorization", bearer(valid())))
                .andExpect(status().isOk()).andExpect(jsonPath("$.length()").value(1))
                .andExpect(jsonPath("$[0].roleCode").value("NOTIFICATION_ADMIN"))
                .andExpect(jsonPath("$[0].application").value("notification"));
        mvc.perform(get("/api/v1/admin/role-recertifications").header("Authorization", bearer(valid())))
                .andExpect(status().isOk()).andExpect(jsonPath("$.length()").value(1))
                .andExpect(jsonPath("$[0].application").value("notification"));
    }

    @Test
    void nguoi_duyet_toan_cuc_thay_hang_cho_cua_moi_application() throws Exception {
        grant(AppAccessApi.GLOBAL_APPROVE);
        Instant now = Instant.now();
        when(rbac.requests(eq("ticket-staff"), any())).thenReturn(List.of(
                new AssignmentRequestView(UUID.randomUUID(), UUID.randomUUID(), "NOTIFICATION_ADMIN", Map.of(),
                        UUID.randomUUID(), now, "notification"),
                new AssignmentRequestView(UUID.randomUUID(), UUID.randomUUID(), "FILE_VIEWER", Map.of(),
                        UUID.randomUUID(), now, "file")));
        // "file" đang tắt nhưng người duyệt toàn cục vẫn thấy để từ chối/rà soát.
        when(appAccess.applications(uid, AppAccessApi.Action.APPROVE))
                .thenReturn(Set.of("identity", "ticket", "notification", "file"));

        mvc.perform(get("/api/v1/admin/role-assignments").header("Authorization", bearer(valid())))
                .andExpect(status().isOk()).andExpect(jsonPath("$.length()").value(2))
                .andExpect(jsonPath("$[1].application").value("file"));
    }

    @Test
    void ma_tran_vai_tro_loc_theo_application() throws Exception {
        grant(AppAccessApi.APP_GRANT);
        when(rbac.listRoles("ticket-staff")).thenReturn(List.of(
                new RoleView("SYSTEM_ADMIN", true, List.of(), Set.of(), "identity"),
                new RoleView("NOTIFICATION_ADMIN", true, List.of(), Set.of(), "notification"),
                new RoleView("NOTIFICATION_EDITOR", false, List.of(), Set.of(), "notification"),
                new RoleView("TICKET_ADMIN", true, List.of(), Set.of(), "ticket")));
        when(appAccess.applications(uid, AppAccessApi.Action.GRANT))
                .thenReturn(Set.of("notification", "ticket"));

        mvc.perform(get("/api/v1/admin/role-matrix").header("Authorization", bearer(valid())))
                .andExpect(status().isOk()).andExpect(jsonPath("$.length()").value(3))
                .andExpect(jsonPath("$[0].code").value("NOTIFICATION_ADMIN"));
        mvc.perform(get("/api/v1/admin/role-matrix?app=ticket").header("Authorization", bearer(valid())))
                .andExpect(status().isOk()).andExpect(jsonPath("$.length()").value(1))
                .andExpect(jsonPath("$[0].code").value("TICKET_ADMIN"));
        mvc.perform(get("/api/v1/admin/role-matrix?app=identity").header("Authorization", bearer(valid())))
                .andExpect(status().isOk()).andExpect(jsonPath("$.length()").value(0));
    }

    @Test
    void danh_sach_application_cua_nguoi_goi() throws Exception {
        grant(AppAccessApi.APP_GRANT);
        when(rbac.applications()).thenReturn(List.of(new ApplicationView("identity", "Identity"),
                new ApplicationView("notification", "Notification Hub"), new ApplicationView("ticket", "Ticket")));
        when(appAccess.applications(uid, AppAccessApi.Action.GRANT)).thenReturn(Set.of("notification"));
        when(appAccess.applications(uid, AppAccessApi.Action.APPROVE)).thenReturn(Set.of("ticket"));

        mvc.perform(get("/api/v1/admin/applications").header("Authorization", bearer(valid())))
                .andExpect(status().isOk()).andExpect(jsonPath("$.length()").value(2))
                .andExpect(jsonPath("$[0].code").value("notification"))
                .andExpect(jsonPath("$[0].nameVi").value("Notification Hub"))
                .andExpect(jsonPath("$[1].code").value("ticket"));

        grant();
        mvc.perform(get("/api/v1/admin/applications").header("Authorization", bearer(valid())))
                .andExpect(status().isForbidden()).andExpect(jsonPath("$.code").value("IDN-4031"));
    }

    // ---- GET/POST /api/v1/admin/users

    @Test
    void danh_ba_nhan_vien_can_quyen_quan_tri() throws Exception {
        mvc.perform(get("/api/v1/admin/users")).andExpect(status().isUnauthorized());
        grant();
        mvc.perform(get("/api/v1/admin/users").header("Authorization", bearer(valid())))
                .andExpect(status().isForbidden());
        mvc.perform(post("/api/v1/admin/users").header("Authorization", bearer(valid()))
                        .contentType(MediaType.APPLICATION_JSON)
                        .content("{\"employeeCode\":\"NV001\",\"displayName\":\"A\"}"))
                .andExpect(status().isForbidden());
        verify(directory, never()).search(any(), org.mockito.ArgumentMatchers.anyInt(),
                org.mockito.ArgumentMatchers.anyInt());
        verify(directory, never()).provision(any());
    }

    @Test
    void tim_nhan_vien_tra_trang_va_khong_cache() throws Exception {
        grant("identity.user.manage");
        UUID staff = UUID.randomUUID();
        when(directory.search(eq("van"), eq(new com.vsp.identity.staffbroker.api.StaffDirectoryApi.StaffFilter(
                null, null, null, null)), eq(0), eq(20))).thenReturn(new com.vsp.identity.staffbroker.api.StaffDirectoryApi.StaffPage(
                List.of(new com.vsp.identity.staffbroker.api.StaffDirectoryApi.StaffSummary(staff, "NV001",
                        "Nguyễn Văn A", "OPS", "ACTIVE", java.util.Set.of("OPS_STAFF"), true)), 1, 0, 20));

        mvc.perform(get("/api/v1/admin/users?q=van").header("Authorization", bearer(valid())))
                .andExpect(status().isOk())
                .andExpect(jsonPath("$.total").value(1))
                .andExpect(jsonPath("$.items[0].employeeCode").value("NV001"))
                .andExpect(jsonPath("$.items[0].roles[0]").value("OPS_STAFF"))
                .andExpect(org.springframework.test.web.servlet.result.MockMvcResultMatchers.header()
                        .string("Cache-Control", org.hamcrest.Matchers.containsString("no-store")));
    }

    @Test
    void tao_truoc_nhan_vien_tra_201_va_ghi_nguoi_tao() throws Exception {
        grant("identity.user.manage");
        UUID created = UUID.randomUUID();
        when(directory.provision(any())).thenReturn(created);

        mvc.perform(post("/api/v1/admin/users").header("Authorization", bearer(valid()))
                        .contentType(MediaType.APPLICATION_JSON)
                        .content("{\"employeeCode\":\"NV001\",\"displayName\":\"Nguyễn Văn A\",\"departmentCode\":\"OPS\"}"))
                .andExpect(status().isCreated())
                .andExpect(jsonPath("$.userId").value(created.toString()))
                .andExpect(jsonPath("$.status").value("PENDING"));
        verify(directory).provision(new com.vsp.identity.staffbroker.api.StaffDirectoryApi.ProvisionStaffCommand(
                "NV001", "Nguyễn Văn A", "OPS", uid));
    }

    @Test
    void tao_truoc_thieu_truong_bat_buoc_tra_422() throws Exception {
        grant("identity.user.manage");
        mvc.perform(post("/api/v1/admin/users").header("Authorization", bearer(valid()))
                        .contentType(MediaType.APPLICATION_JSON).content("{\"employeeCode\":\"NV001\"}"))
                .andExpect(status().isUnprocessableEntity());
        verify(directory, never()).provision(any());
    }

    // ---- step-up USER_ADMIN

    private String loggedInMinutesAgo(long minutes) throws Exception {
        return tokenWithAuthTime(Instant.now().minusSeconds(minutes * 60));
    }

    @Test
    void thao_tac_quan_tri_khi_xac_thuc_qua_10_phut_phai_step_up() throws Exception {
        grant("identity.user.manage", "identity.role.approve");
        String stale = loggedInMinutesAgo(11);

        mvc.perform(post("/api/v1/admin/users/" + UUID.randomUUID() + "/enable").header("Authorization", bearer(stale)))
                .andExpect(status().isForbidden()).andExpect(jsonPath("$.code").value("IDN-4034"));
        mvc.perform(put("/api/v1/admin/users/" + UUID.randomUUID() + "/roles").header("Authorization", bearer(stale))
                        .contentType(MediaType.APPLICATION_JSON).content("{\"roleCode\":\"OPS_STAFF\"}"))
                .andExpect(jsonPath("$.code").value("IDN-4034"));
        mvc.perform(post("/api/v1/admin/role-assignments/" + UUID.randomUUID() + "/approve")
                .header("Authorization", bearer(stale))).andExpect(jsonPath("$.code").value("IDN-4034"));
        mvc.perform(post("/api/v1/admin/users").header("Authorization", bearer(stale))
                        .contentType(MediaType.APPLICATION_JSON)
                        .content("{\"employeeCode\":\"NV001\",\"displayName\":\"A\"}"))
                .andExpect(jsonPath("$.code").value("IDN-4034"));
        verify(accounts, never()).enable(any(), any());
        verify(rbac, never()).assign(any());
        verify(rbac, never()).approve(any(), any());
        verify(directory, never()).provision(any());
    }

    @Test
    void thao_tac_quan_tri_trong_10_phut_va_thao_tac_chi_doc_khong_can_step_up() throws Exception {
        grant("identity.user.manage");
        UUID target = UUID.randomUUID();

        mvc.perform(post("/api/v1/admin/users/" + target + "/enable")
                .header("Authorization", bearer(loggedInMinutesAgo(9)))).andExpect(status().isNoContent());
        verify(accounts).enable(org.mockito.ArgumentMatchers.eq(target), any());
        when(rbac.listRoles(any())).thenReturn(List.of());
        mvc.perform(get("/api/v1/admin/role-matrix").header("Authorization", bearer(loggedInMinutesAgo(60))))
                .andExpect(status().isOk());
    }

    @Test
    void khong_co_quyen_thi_403_idn_4031_truoc_khi_xet_step_up() throws Exception {
        grant();
        mvc.perform(post("/api/v1/admin/users/" + UUID.randomUUID() + "/enable")
                        .header("Authorization", bearer(loggedInMinutesAgo(60))))
                .andExpect(status().isForbidden()).andExpect(jsonPath("$.code").value("IDN-4031"));
    }

    @Test
    void bat_dau_step_up_dung_sid_va_sub_cua_token() throws Exception {
        when(broker.beginStepUp(sid, uid)).thenReturn("https://sso.test/authorize?prompt=login");

        mvc.perform(post("/backoffice/v1/auth/step-up").header("Authorization", bearer(valid())))
                .andExpect(status().isOk())
                .andExpect(jsonPath("$.authorizationUrl").value("https://sso.test/authorize?prompt=login"));
        mvc.perform(post("/backoffice/v1/auth/step-up")).andExpect(status().isUnauthorized());
    }

    // ---- đăng nhập mạng xã hội

    @Test
    void dang_nhap_mang_xa_hoi_khong_can_token() throws Exception {
        when(social.issueNonce()).thenReturn(new com.vsp.identity.auth.api.SocialLoginApi.SocialNonce("n-1",
                Instant.now().plusSeconds(300)));

        mvc.perform(post("/api/v1/auth/social/nonce")).andExpect(status().isOk())
                .andExpect(jsonPath("$.nonce").value("n-1"));
    }

    @Test
    void lan_dau_tra_404_idn_4043_kem_ve_lien_ket() throws Exception {
        when(social.exchange(any())).thenThrow(new com.vsp.identity.shared.kernel.DomainException(
                com.vsp.identity.shared.kernel.IdentityError.SOCIAL_LINK_REQUIRED)
                .with("socialTicket", "t-1").with("socialTicketExpiresIn", 600L));

        mvc.perform(post("/api/v1/auth/social/google/exchange").contentType(MediaType.APPLICATION_JSON)
                        .content("{\"idToken\":\"eyJ\",\"nonce\":\"n-1\",\"channel\":\"APP\"}"))
                .andExpect(status().isNotFound()).andExpect(jsonPath("$.code").value("IDN-4043"))
                .andExpect(jsonPath("$.socialTicket").value("t-1"))
                .andExpect(jsonPath("$.socialTicketExpiresIn").value(600));
        verify(social).exchange(org.mockito.ArgumentMatchers.argThat(c -> c.provider().equals("google")
                && c.tenantCode().equals("ticket-customer") && c.nonce().equals("n-1")));
    }

    @Test
    void hoan_tat_lien_ket_khong_can_token_va_thieu_truong_tra_422() throws Exception {
        mvc.perform(post("/api/v1/auth/social/complete").contentType(MediaType.APPLICATION_JSON)
                        .content("{\"socialTicket\":\"t-1\",\"phone\":\"0912345678\",\"channel\":\"APP\"}"))
                .andExpect(status().isUnprocessableEntity());
        verify(social, never()).complete(any());
    }

    // ---- webview đối tác

    @Test
    void webview_doi_tac_chuyen_huong_khong_can_token() throws Exception {
        when(partners.beginLogin("ticket-customer", "momo")).thenReturn("https://oidc.momo.test/authorize?state=s");

        mvc.perform(get("/api/v1/auth/partner-oidc/momo/authorize")).andExpect(status().isFound())
                .andExpect(org.springframework.test.web.servlet.result.MockMvcResultMatchers.header()
                        .string("Location", "https://oidc.momo.test/authorize?state=s"));
    }

    @Test
    void nguoi_dung_doi_tac_moi_nhan_422_kem_ve_dang_ky() throws Exception {
        when(partners.complete(any())).thenThrow(new com.vsp.identity.shared.kernel.DomainException(
                com.vsp.identity.shared.kernel.IdentityError.CONSENT_REQUIRED).with("partnerTicket", "p-1"));

        mvc.perform(post("/api/v1/auth/partner-oidc/MOMO/callback").contentType(MediaType.APPLICATION_JSON)
                        .content("{\"code\":\"c\",\"state\":\"s\"}"))
                .andExpect(status().isUnprocessableEntity()).andExpect(jsonPath("$.code").value("IDN-4223"))
                .andExpect(jsonPath("$.partnerTicket").value("p-1"));
        mvc.perform(post("/api/v1/auth/partner-oidc/MOMO/register").contentType(MediaType.APPLICATION_JSON)
                        .content("{\"partnerTicket\":\"p-1\"}"))
                .andExpect(status().isUnprocessableEntity());
        verify(partners, never()).register(any());
    }

    // ---- GET /api/v1/me/authz?app=

    private String staffToken() throws Exception {
        Instant now = Instant.now();
        return token("ticket-staff", STAFF_ISS, "ticket-platform", now.minusSeconds(5), now.plusSeconds(900),
                keys.activeKey("ticket-staff"));
    }

    @Test
    void me_authz_chi_tra_quyen_cua_app() throws Exception {
        when(sessions.findActive(sid)).thenReturn(Optional.of(view(sid, uid, Instant.now())));
        when(rbac.authzContext(uid)).thenReturn(new com.vsp.identity.rbac.api.AuthzContextView(uid, List.of(
                new com.vsp.identity.rbac.api.AuthzContextView.RoleGrant("NOTIFICATION_ADMIN",
                        Set.of("notification.template.edit", "notification.template.view"),
                        Map.of("channels", List.of("SMS")), "notification"),
                new com.vsp.identity.rbac.api.AuthzContextView.RoleGrant("NOTIFICATION_AUDITOR",
                        Set.of("notification.log.view"), Map.of("channels", List.of("EMAIL")), "notification"),
                new com.vsp.identity.rbac.api.AuthzContextView.RoleGrant("TICKET_OFFICE_MANAGER",
                        Set.of("ticket.booking.view"), Map.of("branchIds", List.of("HNI")), "ticket")),
                Set.of("notification.template.edit", "notification.template.view", "notification.log.view",
                        "ticket.booking.view"),
                Map.of("channels", List.of("SMS", "EMAIL"), "branchIds", List.of("HNI"))));

        mvc.perform(get("/api/v1/me/authz").param("app", "notification")
                        .header("Authorization", bearer(staffToken())))
                .andExpect(status().isOk())
                .andExpect(org.springframework.test.web.servlet.result.MockMvcResultMatchers.header()
                        .string("Cache-Control", org.hamcrest.Matchers.containsString("no-store")))
                .andExpect(jsonPath("$.application").value("notification"))
                .andExpect(jsonPath("$.roles[0]").value("NOTIFICATION_ADMIN"))
                .andExpect(jsonPath("$.roles[1]").value("NOTIFICATION_AUDITOR"))
                .andExpect(jsonPath("$.roles.length()").value(2))
                .andExpect(jsonPath("$.permissions[0]").value("notification.log.view"))
                .andExpect(jsonPath("$.permissions[1]").value("notification.template.edit"))
                .andExpect(jsonPath("$.permissions[2]").value("notification.template.view"))
                .andExpect(jsonPath("$.permissions.length()").value(3))
                .andExpect(jsonPath("$.scope.channels[0]").value("EMAIL"))
                .andExpect(jsonPath("$.scope.channels[1]").value("SMS"))
                .andExpect(jsonPath("$.scope.branchIds").doesNotExist());
    }

    @Test
    void me_authz_token_khach_tra_403() throws Exception {
        when(sessions.findActive(sid)).thenReturn(Optional.of(view(sid, uid, Instant.now())));
        mvc.perform(get("/api/v1/me/authz").param("app", "notification").header("Authorization", bearer(valid())))
                .andExpect(status().isForbidden()).andExpect(jsonPath("$.code").value("IDN-4031"));
        verify(rbac, never()).authzContext(any());
    }

    @Test
    void me_authz_thieu_app_tra_422() throws Exception {
        when(sessions.findActive(sid)).thenReturn(Optional.of(view(sid, uid, Instant.now())));
        mvc.perform(get("/api/v1/me/authz").header("Authorization", bearer(staffToken())))
                .andExpect(status().isUnprocessableEntity()).andExpect(jsonPath("$.code").value("IDN-4222"));
    }

    @Test
    void me_authz_khong_token_tra_401() throws Exception {
        mvc.perform(get("/api/v1/me/authz").param("app", "notification")).andExpect(status().isUnauthorized());
    }

    // ---- GET /api/v1/me/staff-profile

    @Test
    void me_staff_profile_tra_ten_da_giai_ma() throws Exception {
        when(sessions.findActive(sid)).thenReturn(Optional.of(view(sid, uid, Instant.now())));
        when(staffRefs.ref(uid)).thenReturn(ref(uid, "NV001", "Nguyễn Văn A"));
        mvc.perform(get("/api/v1/me/staff-profile").header("Authorization", bearer(staffToken())))
                .andExpect(status().isOk())
                .andExpect(org.springframework.test.web.servlet.result.MockMvcResultMatchers.header()
                        .string("Cache-Control", org.hamcrest.Matchers.containsString("no-store")))
                .andExpect(jsonPath("$.userId").value(uid.toString()))
                .andExpect(jsonPath("$.employeeCode").value("NV001"))
                .andExpect(jsonPath("$.displayName").value("Nguyễn Văn A"));
    }

    @Test
    void me_staff_profile_khong_co_ho_so_tra_404() throws Exception {
        when(sessions.findActive(sid)).thenReturn(Optional.of(view(sid, uid, Instant.now())));
        when(staffRefs.ref(uid)).thenReturn(null);
        mvc.perform(get("/api/v1/me/staff-profile").header("Authorization", bearer(staffToken())))
                .andExpect(status().isNotFound());
    }

    @Test
    void me_staff_profile_token_khach_tra_403() throws Exception {
        when(sessions.findActive(sid)).thenReturn(Optional.of(view(sid, uid, Instant.now())));
        mvc.perform(get("/api/v1/me/staff-profile").header("Authorization", bearer(valid())))
                .andExpect(status().isForbidden()).andExpect(jsonPath("$.code").value("IDN-4031"));
        verify(staffRefs, never()).ref(any());
    }

    @Test
    void me_staff_profile_khong_token_tra_401() throws Exception {
        mvc.perform(get("/api/v1/me/staff-profile")).andExpect(status().isUnauthorized());
    }
}
