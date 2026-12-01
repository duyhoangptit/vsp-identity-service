package com.vsp.identity.staffbroker.infrastructure.web;

import java.util.UUID;
import jakarta.servlet.http.HttpServletRequest;
import jakarta.validation.Valid;
import jakarta.validation.constraints.NotBlank;
import jakarta.validation.constraints.Size;
import org.springframework.beans.factory.annotation.Value;
import org.springframework.security.core.annotation.AuthenticationPrincipal;
import org.springframework.security.oauth2.jwt.Jwt;
import org.springframework.web.bind.annotation.PostMapping;
import org.springframework.web.bind.annotation.RequestBody;
import org.springframework.web.bind.annotation.RequestHeader;
import org.springframework.web.bind.annotation.RequestMapping;
import org.springframework.web.bind.annotation.RestController;
import com.vsp.identity.shared.infrastructure.web.ClientIpResolver;
import com.vsp.identity.staffbroker.api.StaffPasswordAuthApi;
import com.vsp.identity.staffbroker.api.StaffPasswordLoginCommand;
import com.vsp.identity.token.api.TokenPair;

/**
 * Đăng nhập nhân viên bằng mã NV + mật khẩu (song song SSO, bật bằng {@code password.enabled} của policy realm).
 * {@code /login} công khai; {@code /step-up/password} cần token nhân viên.
 */
@RestController
@RequestMapping("/backoffice/v1/auth")
public class StaffPasswordController {

    private final StaffPasswordAuthApi auth;
    private final int trustedProxies;

    public StaffPasswordController(StaffPasswordAuthApi auth,
                                   @Value("${identity.web.trusted-proxy-count:1}") int trustedProxies) {
        this.auth = auth;
        this.trustedProxies = trustedProxies;
    }

    @PostMapping("/login")
    public TokenPair login(@Valid @RequestBody LoginBody body, HttpServletRequest request,
                           @RequestHeader(value = "X-Request-Id", required = false) String requestId) {
        String ip = ClientIpResolver.resolve(request.getHeader("X-Forwarded-For"), request.getRemoteAddr(),
                trustedProxies);
        return auth.login(new StaffPasswordLoginCommand(body.employeeCode(), body.password(), body.channel(), ip,
                requestId));
    }

    @PostMapping("/step-up/password")
    public TokenPair stepUp(@AuthenticationPrincipal Jwt jwt, @Valid @RequestBody StepUpPasswordBody body) {
        return auth.stepUp(UUID.fromString(jwt.getClaimAsString("sid")), UUID.fromString(jwt.getSubject()),
                body.password());
    }

    public record LoginBody(@NotBlank @Size(max = 32) String employeeCode, @NotBlank @Size(max = 128) String password,
                            String channel) {

        @Override
        public String toString() {
            return "LoginBody[channel=" + channel + "]";
        }
    }

    public record StepUpPasswordBody(@NotBlank @Size(max = 128) String password) {

        @Override
        public String toString() {
            return "StepUpPasswordBody[]";
        }
    }
}
