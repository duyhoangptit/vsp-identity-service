package com.vsp.identity.auth.infrastructure.web;

import com.vsp.identity.shared.infrastructure.web.ClientIpResolver;
import jakarta.servlet.http.HttpServletRequest;
import jakarta.validation.Valid;
import jakarta.validation.constraints.NotBlank;
import jakarta.validation.constraints.Size;
import java.util.List;
import org.springframework.beans.factory.annotation.Value;
import org.springframework.web.bind.annotation.PathVariable;
import org.springframework.web.bind.annotation.PostMapping;
import org.springframework.web.bind.annotation.RequestBody;
import org.springframework.web.bind.annotation.RequestHeader;
import org.springframework.web.bind.annotation.RequestMapping;
import org.springframework.web.bind.annotation.RestController;
import com.vsp.identity.account.api.ConsentAcceptance;
import com.vsp.identity.auth.api.SocialLoginApi;
import com.vsp.identity.auth.api.SocialLoginApi.CompleteCommand;
import com.vsp.identity.auth.api.SocialLoginApi.ExchangeCommand;
import com.vsp.identity.auth.api.SocialLoginApi.SocialNonce;
import com.vsp.identity.auth.infrastructure.web.AuthController.LoginResponse;

/**
 * Đăng nhập Google/Apple trên app (CLAUDE.md mục 8.1): xin {@code /nonce}, đưa nonce vào SDK, gửi id_token tới
 * {@code /{provider}/exchange}. Lần đầu nhận IDN-4043 kèm {@code socialTicket}: xin OTP qua {@code /otp/send} rồi gọi
 * {@code /complete}.
 */
@RestController
@RequestMapping("/api/v1/auth/social")
public class SocialAuthController {

    private final SocialLoginApi social;
    private final String tenantCode;
    private final int trustedProxies;

    public SocialAuthController(SocialLoginApi social,
                                @Value("${identity.customer-tenant:ticket-customer}") String tenantCode,
                                @Value("${identity.web.trusted-proxy-count:1}") int trustedProxies) {
        this.social = social;
        this.tenantCode = tenantCode;
        this.trustedProxies = trustedProxies;
    }

    @PostMapping("/nonce")
    public SocialNonce nonce() {
        return social.issueNonce();
    }

    @PostMapping("/{provider}/exchange")
    public LoginResponse exchange(@PathVariable("provider") String provider, @Valid @RequestBody ExchangeBody body,
                                  HttpServletRequest request,
                                  @RequestHeader(value = "X-Request-Id", required = false) String requestId) {
        return LoginResponse.of(social.exchange(new ExchangeCommand(tenantCode, provider, body.idToken(), body.nonce(),
                body.channel(), body.deviceRef(), clientIp(request), requestId)));
    }

    @PostMapping("/complete")
    public LoginResponse complete(@Valid @RequestBody CompleteBody body, HttpServletRequest request,
                                  @RequestHeader(value = "X-Request-Id", required = false) String requestId) {
        return LoginResponse.of(social.complete(new CompleteCommand(tenantCode, body.socialTicket(), body.phone(),
                body.otp(), body.consents(), body.channel(), body.deviceRef(), clientIp(request), requestId)));
    }

    private String clientIp(HttpServletRequest request) {
        return ClientIpResolver.resolve(request.getHeader("X-Forwarded-For"), request.getRemoteAddr(),
                trustedProxies);
    }

    public record ExchangeBody(@NotBlank @Size(max = 8192) String idToken, @NotBlank @Size(max = 128) String nonce,
                               @NotBlank String channel, String deviceRef) {

        @Override
        public String toString() {
            return "ExchangeBody[channel=" + channel + "]";
        }
    }

    /** {@code consents} chỉ bắt buộc khi SĐT chưa có tài khoản (đăng ký mới). */
    public record CompleteBody(@NotBlank String socialTicket, @NotBlank String phone, @NotBlank String otp,
                               @Size(max = 20) @Valid List<ConsentAcceptance> consents, @NotBlank String channel,
                               String deviceRef) {

        @Override
        public String toString() {
            return "CompleteBody[channel=" + channel + "]";
        }
    }
}
