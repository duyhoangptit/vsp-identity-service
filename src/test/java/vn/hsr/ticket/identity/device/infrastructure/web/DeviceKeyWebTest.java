package vn.hsr.ticket.identity.device.infrastructure.web;

import static org.assertj.core.api.Assertions.assertThat;
import static org.mockito.ArgumentMatchers.any;
import static org.mockito.Mockito.mock;
import static org.mockito.Mockito.never;
import static org.mockito.Mockito.verify;
import static org.mockito.Mockito.when;
import static org.springframework.test.web.servlet.request.MockMvcRequestBuilders.delete;
import static org.springframework.test.web.servlet.request.MockMvcRequestBuilders.get;
import static org.springframework.test.web.servlet.request.MockMvcRequestBuilders.post;
import static org.springframework.test.web.servlet.result.MockMvcResultMatchers.header;
import static org.springframework.test.web.servlet.result.MockMvcResultMatchers.jsonPath;
import static org.springframework.test.web.servlet.result.MockMvcResultMatchers.status;

import java.time.Instant;
import java.util.List;
import java.util.Optional;
import java.util.UUID;
import org.junit.jupiter.api.AfterEach;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;
import org.mockito.ArgumentCaptor;
import org.springframework.http.MediaType;
import org.springframework.security.core.context.SecurityContextHolder;
import org.springframework.security.oauth2.jwt.Jwt;
import org.springframework.security.oauth2.server.resource.authentication.JwtAuthenticationToken;
import org.springframework.security.web.method.annotation.AuthenticationPrincipalArgumentResolver;
import org.springframework.test.web.servlet.MockMvc;
import org.springframework.test.web.servlet.setup.MockMvcBuilders;
import vn.hsr.ticket.identity.auth.api.AuthResult;
import vn.hsr.ticket.identity.auth.api.DeviceKeyAuthApi;
import vn.hsr.ticket.identity.auth.api.DeviceKeyBindCommand;
import vn.hsr.ticket.identity.auth.api.DeviceKeyLoginCommand;
import vn.hsr.ticket.identity.auth.infrastructure.web.DeviceKeyController;
import vn.hsr.ticket.identity.device.api.BoundDevice;
import vn.hsr.ticket.identity.device.api.DeviceApi;
import vn.hsr.ticket.identity.device.api.DevicePlatform;
import vn.hsr.ticket.identity.device.api.DeviceView;
import vn.hsr.ticket.identity.session.api.SessionApi;
import vn.hsr.ticket.identity.session.api.SessionView;
import vn.hsr.ticket.identity.shared.infrastructure.web.ProblemExceptionHandler;
import vn.hsr.ticket.identity.token.api.TokenPair;

class DeviceKeyWebTest {

    private final DeviceKeyAuthApi deviceKeyAuth = mock(DeviceKeyAuthApi.class);
    private final DeviceApi devices = mock(DeviceApi.class);
    private final SessionApi sessions = mock(SessionApi.class);
    private final UUID uid = UUID.randomUUID();
    private final UUID sid = UUID.randomUUID();
    private final Instant authTime = Instant.parse("2026-10-29T08:00:00Z");
    private MockMvc mvc;

    @BeforeEach
    void setUp() {
        mvc = MockMvcBuilders.standaloneSetup(new DeviceKeyController(deviceKeyAuth, "ticket-customer", 1),
                        new MyDevicesController(devices, sessions))
                .setControllerAdvice(new ProblemExceptionHandler())
                .setCustomArgumentResolvers(new AuthenticationPrincipalArgumentResolver())
                .build();
        Jwt jwt = Jwt.withTokenValue("t").header("alg", "ES256")
                .issuer("https://id.example/t/ticket-customer").subject(uid.toString())
                .claim("sid", sid.toString()).claim("amr", List.of("otp"))
                .claim("auth_time", authTime.getEpochSecond()).build();
        SecurityContextHolder.getContext().setAuthentication(new JwtAuthenticationToken(jwt));
    }

    @AfterEach
    void tearDown() {
        SecurityContextHolder.clearContext();
    }

    @Test
    void login_tra_token() throws Exception {
        when(deviceKeyAuth.login(any())).thenReturn(new AuthResult(uid, false,
                new TokenPair("access-1", "refresh-1", "Bearer", 900)));

        mvc.perform(post("/api/v1/auth/device-key/login").contentType(MediaType.APPLICATION_JSON)
                        .header("X-Forwarded-For", "203.0.113.7").header("X-Request-Id", "req-1")
                        .content("{\"challengeId\":\"c1\",\"credentialId\":\"cred-1\",\"signature\":\"sig\","
                                + "\"channel\":\"APP\"}"))
                .andExpect(status().isOk())
                .andExpect(jsonPath("$.tokens.accessToken").value("access-1"))
                .andExpect(jsonPath("$.userId").value(uid.toString()));

        ArgumentCaptor<DeviceKeyLoginCommand> cmd = ArgumentCaptor.forClass(DeviceKeyLoginCommand.class);
        verify(deviceKeyAuth).login(cmd.capture());
        assertThat(cmd.getValue().tenantCode()).isEqualTo("ticket-customer");
        assertThat(cmd.getValue().ipAddress()).isEqualTo("203.0.113.7");
        assertThat(cmd.getValue().requestId()).isEqualTo("req-1");
    }

    @Test
    void credential_id_qua_dai_tra_422() throws Exception {
        mvc.perform(post("/api/v1/auth/device-key/challenge").contentType(MediaType.APPLICATION_JSON)
                        .content("{\"credentialId\":\"" + "x".repeat(65) + "\"}"))
                .andExpect(status().isUnprocessableContent())
                .andExpect(jsonPath("$.code").value("IDN-4222"));
        verify(deviceKeyAuth, never()).loginChallenge(any(), any());
    }

    @Test
    void channel_qua_16_ky_tu_tra_422() throws Exception {
        // auth_session.channel_code là varchar(16).
        mvc.perform(post("/api/v1/auth/device-key/login").contentType(MediaType.APPLICATION_JSON)
                        .content("{\"challengeId\":\"c1\",\"credentialId\":\"cred-1\",\"signature\":\"sig\","
                                + "\"channel\":\"" + "A".repeat(17) + "\"}"))
                .andExpect(status().isUnprocessableContent())
                .andExpect(jsonPath("$.code").value("IDN-4222"));
        verify(deviceKeyAuth, never()).login(any());
    }

    @Test
    void platform_la_tra_422() throws Exception {
        mvc.perform(post("/api/v1/auth/device-key/register").contentType(MediaType.APPLICATION_JSON)
                        .content("{\"challengeId\":\"c1\",\"deviceId\":\"install-12345\",\"platform\":\"WINDOWS\","
                                + "\"publicKey\":\"pk\",\"signature\":\"sig\"}"))
                .andExpect(status().isUnprocessableContent())
                .andExpect(jsonPath("$.code").value("IDN-4222"));
        verify(deviceKeyAuth, never()).bind(any());
    }

    @Test
    void dang_ky_dung_thong_tin_trong_token() throws Exception {
        UUID deviceId = UUID.randomUUID();
        when(deviceKeyAuth.bind(any())).thenReturn(new BoundDevice(deviceId, "cred-1"));

        mvc.perform(post("/api/v1/auth/device-key/register").contentType(MediaType.APPLICATION_JSON)
                        .content("{\"challengeId\":\"c1\",\"deviceId\":\"install-12345\",\"platform\":\"IOS\","
                                + "\"deviceName\":\"iPhone\",\"publicKey\":\"pk\",\"signature\":\"sig\"}"))
                .andExpect(status().isCreated())
                .andExpect(jsonPath("$.deviceId").value(deviceId.toString()))
                .andExpect(jsonPath("$.credentialId").value("cred-1"));

        ArgumentCaptor<DeviceKeyBindCommand> cmd = ArgumentCaptor.forClass(DeviceKeyBindCommand.class);
        verify(deviceKeyAuth).bind(cmd.capture());
        DeviceKeyBindCommand.Caller caller = cmd.getValue().caller();
        assertThat(caller.userId()).isEqualTo(uid);
        assertThat(caller.sessionId()).isEqualTo(sid);
        assertThat(caller.tenantCode()).isEqualTo("ticket-customer");
        assertThat(caller.amr()).containsExactly("otp");
        assertThat(caller.authTime()).isEqualTo(authTime);
        assertThat(caller.scope()).isNull();
        assertThat(cmd.getValue().platform()).isEqualTo(DevicePlatform.IOS);
    }

    @Test
    void danh_sach_thiet_bi_no_store() throws Exception {
        UUID current = UUID.randomUUID();
        UUID other = UUID.randomUUID();
        Instant t = Instant.parse("2026-10-01T00:00:00Z");
        when(devices.listActive(uid)).thenReturn(List.of(
                new DeviceView(current, DevicePlatform.IOS, "iPhone", true, t, t),
                new DeviceView(other, DevicePlatform.ANDROID, "Pixel", true, t, t)));
        when(sessions.findActive(sid)).thenReturn(Optional.of(new SessionView(sid, uid, 1, "APP", null,
                List.of("devkey"), 2, t, t.plusSeconds(3600), t, null, current)));

        mvc.perform(get("/api/v1/me/devices"))
                .andExpect(status().isOk())
                .andExpect(header().string("Cache-Control", org.hamcrest.Matchers.containsString("no-store")))
                .andExpect(jsonPath("$[0].deviceId").value(current.toString()))
                .andExpect(jsonPath("$[0].current").value(true))
                .andExpect(jsonPath("$[0].hasDeviceKey").value(true))
                .andExpect(jsonPath("$[1].current").value(false));
    }

    @Test
    void go_thiet_bi_tra_204() throws Exception {
        UUID deviceId = UUID.randomUUID();
        mvc.perform(delete("/api/v1/me/devices/" + deviceId)).andExpect(status().isNoContent());
        verify(devices).revoke(uid, deviceId);
    }

    @Test
    void dto_khong_in_khoa_va_chu_ky() {
        var body = new DeviceKeyController.RegisterBody("c1", "install-12345", DevicePlatform.IOS, "iPhone cua An",
                "PUBLIC-KEY-VALUE", "SIGNATURE-VALUE");
        var login = new DeviceKeyController.LoginBody("c1", "cred-1", "SIGNATURE-VALUE", "APP");

        assertThat(body.toString()).doesNotContain("PUBLIC-KEY-VALUE", "SIGNATURE-VALUE", "iPhone cua An");
        assertThat(login.toString()).doesNotContain("SIGNATURE-VALUE");
    }
}
