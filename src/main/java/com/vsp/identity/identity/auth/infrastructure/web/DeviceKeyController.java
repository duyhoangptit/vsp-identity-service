package com.vsp.identity.auth.infrastructure.web;

import com.vsp.identity.shared.infrastructure.web.ClientIpResolver;
import jakarta.servlet.http.HttpServletRequest;
import jakarta.validation.Valid;
import jakarta.validation.constraints.NotBlank;
import jakarta.validation.constraints.NotNull;
import jakarta.validation.constraints.Size;
import java.net.URI;
import java.time.Instant;
import java.util.List;
import java.util.UUID;
import org.springframework.beans.factory.annotation.Value;
import org.springframework.http.HttpStatus;
import org.springframework.security.core.annotation.AuthenticationPrincipal;
import org.springframework.security.oauth2.jwt.Jwt;
import org.springframework.web.bind.annotation.PostMapping;
import org.springframework.web.bind.annotation.RequestBody;
import org.springframework.web.bind.annotation.RequestHeader;
import org.springframework.web.bind.annotation.RequestMapping;
import org.springframework.web.bind.annotation.ResponseStatus;
import org.springframework.web.bind.annotation.RestController;
import com.vsp.identity.auth.api.DeviceKeyAuthApi;
import com.vsp.identity.auth.api.DeviceKeyBindCommand;
import com.vsp.identity.auth.api.DeviceKeyLoginCommand;
import com.vsp.identity.auth.infrastructure.web.AuthController.LoginResponse;
import com.vsp.identity.device.api.BoundDevice;
import com.vsp.identity.device.api.DeviceChallengeView;
import com.vsp.identity.device.api.DevicePlatform;

/**
 * Khoá gắn thiết bị (CLAUDE.md mục 7.3, 8.1). {@code /register/challenge} và {@code /register} cần token (phiên khách
 * đã qua OTP trong 10 phút); {@code /challenge} và {@code /login} không cần token.
 */
@RestController
@RequestMapping("/api/v1/auth/device-key")
public class DeviceKeyController {

    private static final String TENANT_PATH = "/t/";

    private final DeviceKeyAuthApi deviceKeys;
    private final String tenantCode;
    private final int trustedProxies;

    public DeviceKeyController(DeviceKeyAuthApi deviceKeys,
                               @Value("${identity.customer-tenant:ticket-customer}") String tenantCode,
                               @Value("${identity.web.trusted-proxy-count:1}") int trustedProxies) {
        this.deviceKeys = deviceKeys;
        this.tenantCode = tenantCode;
        this.trustedProxies = trustedProxies;
    }

    @PostMapping("/register/challenge")
    public DeviceChallengeView registrationChallenge(@AuthenticationPrincipal Jwt jwt) {
        return deviceKeys.registrationChallenge(caller(jwt));
    }

    @PostMapping("/register")
    @ResponseStatus(HttpStatus.CREATED)
    public BoundDevice register(@AuthenticationPrincipal Jwt jwt, @Valid @RequestBody RegisterBody body) {
        return deviceKeys.bind(new DeviceKeyBindCommand(caller(jwt), body.challengeId(), body.deviceId(),
                body.platform(), body.deviceName(), body.publicKey(), body.signature()));
    }

    @PostMapping("/challenge")
    public DeviceChallengeView loginChallenge(@Valid @RequestBody ChallengeBody body, HttpServletRequest request) {
        return deviceKeys.loginChallenge(body.credentialId(), clientIp(request));
    }

    @PostMapping("/login")
    public LoginResponse login(@Valid @RequestBody LoginBody body, HttpServletRequest request,
                               @RequestHeader(value = "X-Request-Id", required = false) String requestId) {
        return LoginResponse.of(deviceKeys.login(new DeviceKeyLoginCommand(tenantCode, body.challengeId(),
                body.credentialId(), body.signature(), body.channel(), clientIp(request), requestId)));
    }

    /** Người gọi lấy từ token đã được resource server kiểm (chữ ký, issuer, hạn, thu hồi). */
    private static DeviceKeyBindCommand.Caller caller(Jwt jwt) {
        Object authTime = jwt.getClaim("auth_time");
        List<String> amr = jwt.getClaimAsStringList("amr");
        return new DeviceKeyBindCommand.Caller(UUID.fromString(jwt.getSubject()),
                UUID.fromString(jwt.getClaimAsString("sid")), tenantOf(jwt),
                amr == null ? List.of() : amr,
                authTime instanceof Number seconds ? Instant.ofEpochSecond(seconds.longValue()) : null,
                jwt.getClaimAsString("scope"));
    }

    /** Realm theo {@code iss} ({@code .../t/<tenant>}), giống {@code TenantJwtDecoders}; token nhân viên bị service từ chối. */
    private static String tenantOf(Jwt jwt) {
        String issuer = jwt.getClaimAsString("iss");
        String path = issuer == null ? null : URI.create(issuer).getPath();
        int at = path == null ? -1 : path.lastIndexOf(TENANT_PATH);
        return at < 0 ? null : path.substring(at + TENANT_PATH.length());
    }

    private String clientIp(HttpServletRequest request) {
        return ClientIpResolver.resolve(request.getHeader("X-Forwarded-For"), request.getRemoteAddr(),
                trustedProxies);
    }

    /** {@code credentialId} giới hạn độ dài vì người gọi ẩn danh và giá trị được lưu cùng challenge ở Redis. */
    public record ChallengeBody(@NotBlank @Size(max = 64) String credentialId) {
    }

    public record RegisterBody(@NotBlank @Size(max = 64) String challengeId,
                               @NotBlank @Size(min = 8, max = 128) String deviceId,
                               @NotNull DevicePlatform platform,
                               @Size(max = 64) String deviceName,
                               @NotBlank @Size(max = 512) String publicKey,
                               @NotBlank @Size(max = 256) String signature) {

        @Override
        public String toString() {
            return "RegisterBody[platform=" + platform + "]";
        }
    }

    public record LoginBody(@NotBlank @Size(max = 64) String challengeId,
                            @NotBlank @Size(max = 64) String credentialId,
                            @NotBlank @Size(max = 256) String signature,
                            @NotBlank @Size(max = 16) String channel) {

        @Override
        public String toString() {
            return "LoginBody[channel=" + channel + "]";
        }
    }
}
