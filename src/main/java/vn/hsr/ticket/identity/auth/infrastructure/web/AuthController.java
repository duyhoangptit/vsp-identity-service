package vn.hsr.ticket.identity.auth.infrastructure.web;

import jakarta.servlet.http.HttpServletRequest;
import jakarta.validation.Valid;
import java.util.UUID;
import org.springframework.beans.factory.annotation.Value;
import org.springframework.http.HttpStatus;
import org.springframework.http.ResponseEntity;
import org.springframework.security.core.annotation.AuthenticationPrincipal;
import org.springframework.security.oauth2.jwt.Jwt;
import org.springframework.web.bind.annotation.PostMapping;
import org.springframework.web.bind.annotation.RequestBody;
import org.springframework.web.bind.annotation.RequestHeader;
import org.springframework.web.bind.annotation.RequestMapping;
import org.springframework.web.bind.annotation.ResponseStatus;
import org.springframework.web.bind.annotation.RestController;
import vn.hsr.ticket.identity.auth.api.AuthApi;
import vn.hsr.ticket.identity.auth.api.AuthResult;
import vn.hsr.ticket.identity.auth.api.OtpLoginCommand;
import vn.hsr.ticket.identity.auth.api.ForgotPasswordCommand;
import vn.hsr.ticket.identity.auth.api.PasswordLoginCommand;
import vn.hsr.ticket.identity.auth.api.ResetPasswordCommand;
import vn.hsr.ticket.identity.auth.api.VerifyMfaCommand;
import vn.hsr.ticket.identity.auth.api.RegisterCommand;
import vn.hsr.ticket.identity.auth.api.RequestOtpCommand;
import vn.hsr.ticket.identity.auth.infrastructure.web.AuthDtos.LogoutBody;
import vn.hsr.ticket.identity.auth.infrastructure.web.AuthDtos.OtpIssuedResponse;
import vn.hsr.ticket.identity.auth.infrastructure.web.AuthDtos.OtpLoginBody;
import vn.hsr.ticket.identity.auth.infrastructure.web.AuthDtos.ForgotPasswordBody;
import vn.hsr.ticket.identity.auth.infrastructure.web.AuthDtos.MfaRequiredResponse;
import vn.hsr.ticket.identity.auth.infrastructure.web.AuthDtos.MfaVerifyBody;
import vn.hsr.ticket.identity.auth.infrastructure.web.AuthDtos.PasswordLoginBody;
import vn.hsr.ticket.identity.auth.infrastructure.web.AuthDtos.ResetPasswordBody;
import vn.hsr.ticket.identity.auth.infrastructure.web.AuthDtos.RefreshBody;
import vn.hsr.ticket.identity.auth.infrastructure.web.AuthDtos.RegisterBody;
import vn.hsr.ticket.identity.auth.infrastructure.web.AuthDtos.RequestOtpBody;
import vn.hsr.ticket.identity.token.api.TokenPair;

/**
 * Realm khách hàng. Đường dẫn theo CLAUDE.md mục 8.1.
 * IP lấy từ X-Forwarded-For: phần tử thứ {@code identity.web.trusted-proxy-count} tính từ phải (mặc định 1 = gateway).
 */
@RestController
@RequestMapping("/api/v1/auth")
public class AuthController {

    private final AuthApi auth;
    private final String tenantCode;
    private final int trustedProxies;

    public AuthController(AuthApi auth, @Value("${identity.customer-tenant:ticket-customer}") String tenantCode,
                          @Value("${identity.web.trusted-proxy-count:1}") int trustedProxies) {
        this.auth = auth;
        this.tenantCode = tenantCode;
        this.trustedProxies = trustedProxies;
    }

    @PostMapping("/otp/send")
    public OtpIssuedResponse requestOtp(@Valid @RequestBody RequestOtpBody body, HttpServletRequest request) {
        var issued = auth.requestLoginOtp(new RequestOtpCommand(tenantCode, body.phone(), clientIp(request)));
        return new OtpIssuedResponse(issued.expiresAt(), issued.resendAfterSeconds());
    }

    @PostMapping("/otp/verify")
    public LoginResponse login(@Valid @RequestBody OtpLoginBody body, HttpServletRequest request,
                               @RequestHeader(value = "X-Request-Id", required = false) String requestId) {
        AuthResult result = auth.loginWithOtp(new OtpLoginCommand(tenantCode, body.phone(), body.otp(),
                body.channel(), body.deviceRef(), clientIp(request), requestId));
        return LoginResponse.of(result);
    }

    /** 200 kèm token, hoặc 202 kèm {@code mfaToken} khi cần yếu tố thứ hai (thiếu hoặc sai device trust token). */
    @PostMapping("/login")
    public ResponseEntity<Object> loginWithPassword(@Valid @RequestBody PasswordLoginBody body,
                                                    HttpServletRequest request,
                                                    @RequestHeader(value = "X-Request-Id", required = false) String requestId) {
        AuthResult result = auth.loginWithPassword(new PasswordLoginCommand(tenantCode, body.phone(), body.password(),
                body.channel(), body.deviceRef(), body.deviceTrustToken(), clientIp(request), requestId));
        if (result.mfaRequired()) {
            var c = result.mfaChallenge();
            return ResponseEntity.status(HttpStatus.ACCEPTED)
                    .body(new MfaRequiredResponse(true, c.mfaToken(), c.methods(), c.expiresAt()));
        }
        return ResponseEntity.ok(LoginResponse.of(result));
    }

    @PostMapping("/mfa/verify")
    public LoginResponse verifyMfa(@Valid @RequestBody MfaVerifyBody body, HttpServletRequest request,
                                   @RequestHeader(value = "X-Request-Id", required = false) String requestId) {
        AuthResult result = auth.verifyMfa(new VerifyMfaCommand(body.mfaToken(), body.otp(), clientIp(request),
                requestId));
        return LoginResponse.of(result);
    }

    @PostMapping("/password/forgot")
    public OtpIssuedResponse forgotPassword(@Valid @RequestBody ForgotPasswordBody body, HttpServletRequest request) {
        var issued = auth.requestPasswordReset(new ForgotPasswordCommand(tenantCode, body.phone(), clientIp(request)));
        return new OtpIssuedResponse(issued.expiresAt(), issued.resendAfterSeconds());
    }

    @PostMapping("/password/reset")
    @ResponseStatus(HttpStatus.NO_CONTENT)
    public void resetPassword(@Valid @RequestBody ResetPasswordBody body, HttpServletRequest request) {
        auth.resetPassword(new ResetPasswordCommand(tenantCode, body.phone(), body.otp(), body.newPassword(),
                clientIp(request)));
    }

    @PostMapping("/register")
    @ResponseStatus(HttpStatus.CREATED)
    public LoginResponse register(@Valid @RequestBody RegisterBody body, HttpServletRequest request,
                                  @RequestHeader(value = "X-Request-Id", required = false) String requestId) {
        AuthResult result = auth.register(new RegisterCommand(tenantCode, body.phone(), body.otp(), body.registrationTicket(),
                body.channel(), body.deviceRef(), clientIp(request), requestId, body.consents(), body.password()));
        return LoginResponse.of(result);
    }

    @PostMapping("/refresh")
    public TokenPair refresh(@Valid @RequestBody RefreshBody body) {
        return auth.refresh(body.refreshToken());
    }

    @PostMapping("/logout")
    @ResponseStatus(HttpStatus.NO_CONTENT)
    public void logout(@AuthenticationPrincipal Jwt jwt, @Valid @RequestBody LogoutBody body) {
        auth.logout(UUID.fromString(jwt.getClaimAsString("sid")), body.refreshToken());
    }

    @PostMapping("/logout-all")
    @ResponseStatus(HttpStatus.NO_CONTENT)
    public void logoutAll(@AuthenticationPrincipal Jwt jwt) {
        auth.logoutAll(UUID.fromString(jwt.getSubject()));
    }

    private String clientIp(HttpServletRequest request) {
        return ClientIpResolver.resolve(request.getHeader("X-Forwarded-For"), request.getRemoteAddr(),
                trustedProxies);
    }

    /** {@code deviceTrustToken} chỉ có khi lần đăng nhập đã qua OTP; client lưu bí mật (Keychain/Keystore). */
    public record LoginResponse(UUID userId, boolean newUser, TokenPair tokens, String deviceTrustToken) {

        static LoginResponse of(AuthResult result) {
            return new LoginResponse(result.userId(), result.newUser(), result.tokens(), result.deviceTrustToken());
        }
    }
}
