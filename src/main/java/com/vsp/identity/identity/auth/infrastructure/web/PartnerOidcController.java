package com.vsp.identity.auth.infrastructure.web;

import com.vsp.identity.shared.infrastructure.web.ClientIpResolver;
import jakarta.servlet.http.HttpServletRequest;
import jakarta.validation.Valid;
import jakarta.validation.constraints.NotBlank;
import jakarta.validation.constraints.NotNull;
import jakarta.validation.constraints.Size;
import java.net.URI;
import java.util.List;
import org.springframework.beans.factory.annotation.Value;
import org.springframework.http.HttpHeaders;
import org.springframework.http.HttpStatus;
import org.springframework.http.ResponseEntity;
import org.springframework.web.bind.annotation.GetMapping;
import org.springframework.web.bind.annotation.PathVariable;
import org.springframework.web.bind.annotation.PostMapping;
import org.springframework.web.bind.annotation.RequestBody;
import org.springframework.web.bind.annotation.RequestHeader;
import org.springframework.web.bind.annotation.RequestMapping;
import org.springframework.web.bind.annotation.RestController;
import com.vsp.identity.account.api.ConsentAcceptance;
import com.vsp.identity.auth.api.PartnerLoginApi;
import com.vsp.identity.auth.api.PartnerLoginApi.CallbackCommand;
import com.vsp.identity.auth.api.PartnerLoginApi.RegisterCommand;
import com.vsp.identity.auth.infrastructure.web.AuthController.LoginResponse;

/**
 * Webview đối tác (CLAUDE.md mục 8.1). App đối tác mở {@code /authorize}, đối tác chuyển về trang SPA
 * ({@code identity.partner.redirect-uri}) kèm {@code code}, {@code state}; SPA gọi {@code /callback} lấy token trong body
 * (token không đi trên URL). Người dùng mới nhận IDN-4223 kèm {@code partnerTicket}: hiện màn đồng ý rồi gọi
 * {@code /register}. Token có claim {@code scope=booking:self}.
 */
@RestController
@RequestMapping("/api/v1/auth/partner-oidc/{channel}")
public class PartnerOidcController {

    private final PartnerLoginApi partners;
    private final String tenantCode;
    private final int trustedProxies;

    public PartnerOidcController(PartnerLoginApi partners,
                                 @Value("${identity.customer-tenant:ticket-customer}") String tenantCode,
                                 @Value("${identity.web.trusted-proxy-count:1}") int trustedProxies) {
        this.partners = partners;
        this.tenantCode = tenantCode;
        this.trustedProxies = trustedProxies;
    }

    @GetMapping("/authorize")
    public ResponseEntity<Void> authorize(@PathVariable("channel") String channel) {
        return ResponseEntity.status(HttpStatus.FOUND)
                .header(HttpHeaders.LOCATION, URI.create(partners.beginLogin(tenantCode, channel)).toString())
                .header(HttpHeaders.CACHE_CONTROL, "no-store").build();
    }

    @PostMapping("/callback")
    public LoginResponse callback(@PathVariable("channel") String channel, @Valid @RequestBody CallbackBody body,
                                  HttpServletRequest request,
                                  @RequestHeader(value = "X-Request-Id", required = false) String requestId) {
        return LoginResponse.of(partners.complete(new CallbackCommand(tenantCode, channel, body.code(), body.state(),
                body.deviceRef(), clientIp(request), requestId)));
    }

    @PostMapping("/register")
    public LoginResponse register(@PathVariable("channel") String channel, @Valid @RequestBody RegisterBody body,
                                  HttpServletRequest request,
                                  @RequestHeader(value = "X-Request-Id", required = false) String requestId) {
        return LoginResponse.of(partners.register(new RegisterCommand(tenantCode, channel, body.partnerTicket(),
                body.consents(), body.deviceRef(), clientIp(request), requestId)));
    }

    private String clientIp(HttpServletRequest request) {
        return ClientIpResolver.resolve(request.getHeader("X-Forwarded-For"), request.getRemoteAddr(),
                trustedProxies);
    }

    public record CallbackBody(@NotBlank @Size(max = 2048) String code, @NotBlank @Size(max = 128) String state,
                               String deviceRef) {

        @Override
        public String toString() {
            return "CallbackBody[]";
        }
    }

    public record RegisterBody(@NotBlank String partnerTicket,
                               @NotNull @Size(max = 20) @Valid List<ConsentAcceptance> consents, String deviceRef) {

        @Override
        public String toString() {
            return "RegisterBody[]";
        }
    }
}
