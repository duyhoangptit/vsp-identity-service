package com.vsp.identity.staffbroker;

import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.assertThatThrownBy;
import static org.mockito.Mockito.mock;
import static org.mockito.Mockito.never;
import static org.mockito.Mockito.verify;

import java.time.Duration;
import java.time.Instant;
import java.util.ArrayList;
import java.util.List;
import java.util.UUID;
import org.junit.jupiter.api.Test;
import com.vsp.identity.auth.api.LoginFailedPayload;
import com.vsp.identity.auth.api.LoginSucceededPayload;
import com.vsp.identity.rbac.api.RbacApi;
import com.vsp.identity.session.api.OpenSessionCommand;
import com.vsp.identity.session.api.SessionView;
import com.vsp.identity.shared.kernel.DomainException;
import com.vsp.identity.shared.kernel.IdentityError;
import com.vsp.identity.shared.kernel.Topics;
import com.vsp.identity.shared.port.OutboxPort;
import com.vsp.identity.staffbroker.api.StaffPasswordLoginCommand;
import com.vsp.identity.staffbroker.application.StaffPasswordAuthService;
import com.vsp.identity.staffbroker.domain.StaffProfile;
import com.vsp.identity.support.Fakes;
import com.vsp.identity.support.Wiring;
import com.vsp.identity.token.api.TokenPair;

class StaffPasswordAuthServiceTest {

    private static final String TENANT = "CUSTOMER"; // tenant duy nhất của Fakes; service không phụ thuộc loại realm
    private static final String PASSWORD = "Mat-khau-dai-10";

    private final Wiring w = new Wiring();
    private final List<StaffProfile> profileRows = new ArrayList<>();
    private final Fakes.MemoryStaffProfiles profiles = new Fakes.MemoryStaffProfiles(profileRows);
    private final RbacApi rbac = mock(RbacApi.class);
    private final Fakes.CountingRateLimiter rateLimiter = new Fakes.CountingRateLimiter();

    private StaffPasswordAuthService service(boolean countsAsMfa) {
        return new StaffPasswordAuthService(TENANT, countsAsMfa, profiles, w.credentials, w.accounts, rbac,
                w.sessions, w.tokens, w.tenants, w.policies, rateLimiter, w.outbox, w.uow, w.clock);
    }

    private void enablePassword() {
        w.policyRepository.put(w.tenants.requireByCode(TENANT).id(), "password:\n  enabled: true\n");
    }

    /** Nhân viên đã kích hoạt; {@code password} null là chưa có mật khẩu. */
    private UUID staff(String code, String password, boolean activate) {
        UUID userId = w.accounts.createProvisionedAccount(TENANT).id();
        if (activate) {
            w.accounts.activateProvisioned(userId);
        }
        profileRows.add(new StaffProfile(userId, code, new byte[0], code.toLowerCase(), 1, null));
        if (password != null) {
            w.credentials.store(userId, w.credentials.hash(password));
        }
        return userId;
    }

    private static StaffPasswordLoginCommand login(String code, String password) {
        return new StaffPasswordLoginCommand(code, password, "BO", "1.2.3.4", "r1");
    }

    private static IdentityError errorOf(Runnable call) {
        try {
            call.run();
        } catch (DomainException e) {
            return e.error();
        }
        throw new AssertionError("không ném DomainException");
    }

    private List<OutboxPort.OutboxMessage> messages(String topic) {
        return w.outbox.messages.stream().filter(m -> m.topic().equals(topic)).toList();
    }

    @Test
    void dang_nhap_dung_tra_token_va_mo_phien_pwd() {
        enablePassword();
        UUID userId = staff("NV001", PASSWORD, true);

        TokenPair tokens = service(false).login(login("NV001", PASSWORD));

        assertThat(tokens).isNotNull();
        assertThat(tokens.accessToken()).isNotBlank();
        List<SessionView> sessions = w.sessions.listActive(userId);
        assertThat(sessions).hasSize(1);
        assertThat(sessions.getFirst().authMethods()).containsExactly("pwd");
        assertThat(sessions.getFirst().authLevel()).isEqualTo(1);
        assertThat(sessions.getFirst().channel()).isEqualTo("BO");
        assertThat(messages(Topics.LOGIN_SUCCEEDED)).singleElement()
                .satisfies(m -> assertThat(((LoginSucceededPayload) m.payload()).method()).isEqualTo("pwd"));
        verify(rbac, never()).activatePendingMfa(userId);
    }

    @Test
    void counts_as_mfa_thi_amr_co_mfa_va_kich_hoat_vai_tro_cho() {
        enablePassword();
        UUID userId = staff("NV001", PASSWORD, true);

        service(true).login(login("NV001", PASSWORD));

        SessionView session = w.sessions.listActive(userId).getFirst();
        assertThat(session.authMethods()).containsExactly("pwd", "mfa");
        assertThat(session.authLevel()).isEqualTo(2);
        verify(rbac).activatePendingMfa(userId);
    }

    @Test
    void sai_ma_sai_mat_khau_chua_co_mat_khau_deu_4011() {
        enablePassword();
        staff("NV001", PASSWORD, true);
        staff("NV002", null, true);
        var svc = service(false);

        assertThat(errorOf(() -> svc.login(login("NV999", PASSWORD)))).isEqualTo(IdentityError.INVALID_CREDENTIALS);
        assertThat(errorOf(() -> svc.login(login("NV001", "Sai-mat-khau-1")))).isEqualTo(IdentityError.INVALID_CREDENTIALS);
        assertThat(errorOf(() -> svc.login(login("NV002", PASSWORD)))).isEqualTo(IdentityError.INVALID_CREDENTIALS);

        List<OutboxPort.OutboxMessage> failed = messages(Topics.LOGIN_FAILED);
        assertThat(failed).hasSize(3);
        assertThat(failed).allSatisfy(m -> {
            assertThat(((LoginFailedPayload) m.payload()).method()).isEqualTo("pwd");
            assertThat(m.payload().toString()).doesNotContain("NV00").doesNotContain("NV999");
            assertThat(m.aggregateId()).doesNotContain("NV");
        });
        assertThat(messages(Topics.LOGIN_SUCCEEDED)).isEmpty();
    }

    @Test
    void password_tat_trong_policy_thi_4031() {
        staff("NV001", PASSWORD, true);

        assertThat(errorOf(() -> service(false).login(login("NV001", PASSWORD)))).isEqualTo(IdentityError.FORBIDDEN);
    }

    @Test
    void tai_khoan_pending_mat_khau_dung_bi_tu_choi() {
        enablePassword();
        UUID userId = staff("NV001", PASSWORD, false);

        assertThat(errorOf(() -> service(false).login(login("NV001", PASSWORD)))).isEqualTo(IdentityError.ACCOUNT_LOCKED);
        assertThat(w.sessions.listActive(userId)).isEmpty();
    }

    @Test
    void ma_nhan_vien_chu_thuong_van_dang_nhap_duoc() {
        enablePassword();
        UUID userId = staff("NV001", PASSWORD, true);

        service(false).login(login(" nv001 ", PASSWORD));

        assertThat(w.sessions.listActive(userId)).hasSize(1);
    }

    @Test
    void kenh_la_bi_tu_choi() {
        enablePassword();
        staff("NV001", PASSWORD, true);

        assertThat(errorOf(() -> service(false).login(new StaffPasswordLoginCommand("NV001", PASSWORD, "WEB", null, null))))
                .isEqualTo(IdentityError.VALIDATION_FAILED);
    }

    @Test
    void vuot_gioi_han_theo_ma_thi_4291() {
        enablePassword();
        staff("NV001", PASSWORD, true);
        var svc = service(false);
        for (int i = 0; i < 10; i++) {
            svc.login(new StaffPasswordLoginCommand("NV001", PASSWORD, "BO", null, null));
        }

        assertThatThrownBy(() -> svc.login(new StaffPasswordLoginCommand("NV001", PASSWORD, "BO", null, null)))
                .isInstanceOfSatisfying(DomainException.class, e -> {
                    assertThat(e.error()).isEqualTo(IdentityError.RATE_LIMITED);
                    assertThat(e.retryAfterSeconds()).isEqualTo(900L);
                });
    }

    @Test
    void lenh_dang_nhap_khong_lo_ma_va_mat_khau_khi_in() {
        assertThat(login("NV001", PASSWORD).toString()).doesNotContain("NV001").doesNotContain(PASSWORD);
    }

    // ---- step-up bằng mật khẩu

    private SessionView loggedIn(StaffPasswordAuthService svc, UUID userId) {
        svc.login(login("NV001", PASSWORD));
        return w.sessions.listActive(userId).getFirst();
    }

    @Test
    void step_up_dung_mat_khau_day_auth_time() {
        enablePassword();
        UUID userId = staff("NV001", PASSWORD, true);
        var svc = service(false);
        SessionView session = loggedIn(svc, userId);
        w.clock.advance(Duration.ofMinutes(20));
        Instant now = w.clock.instant();

        TokenPair tokens = svc.stepUp(session.id(), userId, PASSWORD);

        assertThat(tokens).isNotNull();
        assertThat(w.sessions.findActive(session.id()).orElseThrow().authenticatedAt()).isEqualTo(now);
        assertThat(messages(Topics.LOGIN_SUCCEEDED)).hasSize(2).last()
                .satisfies(m -> assertThat(((LoginSucceededPayload) m.payload()).method()).isEqualTo("pwd"));
    }

    @Test
    void step_up_sai_mat_khau_4014() {
        enablePassword();
        UUID userId = staff("NV001", PASSWORD, true);
        var svc = service(false);
        SessionView session = loggedIn(svc, userId);
        Instant before = session.authenticatedAt();
        w.clock.advance(Duration.ofMinutes(20));

        assertThat(errorOf(() -> svc.stepUp(session.id(), userId, "Sai-mat-khau-1")))
                .isEqualTo(IdentityError.STEP_UP_FAILED);
        assertThat(w.sessions.findActive(session.id()).orElseThrow().authenticatedAt()).isEqualTo(before);
    }

    @Test
    void step_up_phien_khong_phai_nhan_vien_bi_cam() {
        enablePassword();
        UUID userId = staff("NV001", PASSWORD, true);
        int otherTenant = w.tenants.requireByCode("STAFF").id();
        SessionView other = w.sessions.open(new OpenSessionCommand(userId, otherTenant, "WEB", null, List.of("otp"), 1,
                Duration.ofHours(1)));
        Instant before = other.authenticatedAt();
        w.clock.advance(Duration.ofMinutes(20));

        assertThat(errorOf(() -> service(false).stepUp(other.id(), userId, PASSWORD))).isEqualTo(IdentityError.FORBIDDEN);
        assertThat(w.sessions.findActive(other.id()).orElseThrow().authenticatedAt()).isEqualTo(before);
    }

    @Test
    void step_up_phien_cua_nguoi_khac_bi_cam() {
        enablePassword();
        UUID userId = staff("NV001", PASSWORD, true);
        UUID otherUser = staff("NV002", PASSWORD, true);
        var svc = service(false);
        SessionView session = loggedIn(svc, userId);

        assertThat(errorOf(() -> svc.stepUp(session.id(), otherUser, PASSWORD))).isEqualTo(IdentityError.FORBIDDEN);
    }

    @Test
    void step_up_khi_password_tat_thi_4031() {
        UUID userId = staff("NV001", PASSWORD, true);
        SessionView session = w.sessions.open(new OpenSessionCommand(userId, w.tenants.requireByCode(TENANT).id(), "BO",
                null, List.of("pwd"), 1, Duration.ofHours(8)));

        assertThat(errorOf(() -> service(false).stepUp(session.id(), userId, PASSWORD)))
                .isEqualTo(IdentityError.FORBIDDEN);
    }

    @Test
    void step_up_mat_khau_khong_nhan_phien_sso() {
        enablePassword();
        UUID userId = staff("NV001", PASSWORD, true);
        SessionView sso = w.sessions.open(new OpenSessionCommand(userId, w.tenants.requireByCode(TENANT).id(), "BO",
                null, List.of("fed", "mfa"), 2, Duration.ofHours(8)));
        Instant before = sso.authenticatedAt();
        w.clock.advance(Duration.ofMinutes(20));

        assertThat(errorOf(() -> service(false).stepUp(sso.id(), userId, PASSWORD))).isEqualTo(IdentityError.FORBIDDEN);
        assertThat(w.sessions.findActive(sso.id()).orElseThrow().authenticatedAt()).isEqualTo(before);
    }
}
