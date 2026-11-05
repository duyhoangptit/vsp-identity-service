package vn.hsr.ticket.identity.staffbroker.infrastructure.web;

import jakarta.validation.Valid;
import jakarta.validation.constraints.NotBlank;
import java.net.URI;
import org.springframework.beans.factory.annotation.Value;
import org.springframework.http.HttpHeaders;
import org.springframework.http.HttpStatus;
import org.springframework.http.ResponseEntity;
import org.springframework.web.bind.annotation.GetMapping;
import org.springframework.web.bind.annotation.PostMapping;
import org.springframework.web.bind.annotation.RequestBody;
import org.springframework.web.bind.annotation.RequestMapping;
import org.springframework.web.bind.annotation.RequestParam;
import org.springframework.web.bind.annotation.ResponseStatus;
import org.springframework.web.bind.annotation.RestController;
import org.springframework.web.util.UriComponentsBuilder;
import vn.hsr.ticket.identity.shared.kernel.DomainException;
import vn.hsr.ticket.identity.staffbroker.api.StaffBrokerApi;
import vn.hsr.ticket.identity.token.api.TokenPair;

/**
 * SSO nhân viên (CLAUDE.md mục 7.4, 8.2). Callback là điều hướng của trình duyệt nên không trả JSON: thành công
 * hoặc lỗi đều chuyển về SPA, SPA đổi mã một lần lấy token qua {@code POST /exchange} (token không đi trên URL).
 */
@RestController
@RequestMapping("/backoffice/v1/auth/sso")
public class StaffSsoController {

    private final StaffBrokerApi broker;
    private final String postLoginRedirect;

    public StaffSsoController(StaffBrokerApi broker,
                              @Value("${identity.sso.post-login-redirect:http://localhost:5173/auth/callback}")
                              String postLoginRedirect) {
        this.broker = broker;
        this.postLoginRedirect = postLoginRedirect;
    }

    @GetMapping("/login")
    public ResponseEntity<Void> login(@RequestParam(value = "channel", required = false) String channel) {
        return redirect(broker.beginLogin(channel));
    }

    @GetMapping("/callback")
    public ResponseEntity<Void> callback(@RequestParam(value = "code", required = false) String code,
                                         @RequestParam(value = "state", required = false) String state,
                                         @RequestParam(value = "error", required = false) String error) {
        if (error != null) {
            return redirect(postLoginUrl("error", "sso_denied"));
        }
        try {
            return redirect(postLoginUrl("code", broker.completeLogin(code, state)));
        } catch (DomainException e) {
            return redirect(postLoginUrl("error", e.error().code()));
        }
    }

    @PostMapping("/exchange")
    public TokenPair exchange(@Valid @RequestBody ExchangeBody body) {
        return broker.exchange(body.code());
    }

    /**
     * Authentik gọi trực tiếp (không có token); an toàn nhờ chữ ký của logout_token. Thiếu token đi chung đường 401
     * với token rỗng (bộ kiểm logout_token từ chối), không phải 422 thiếu tham số.
     */
    @PostMapping(value = "/backchannel-logout", consumes = "application/x-www-form-urlencoded")
    @ResponseStatus(HttpStatus.OK)
    public void backchannelLogout(@RequestParam(value = "logout_token", required = false) String logoutToken) {
        broker.backchannelLogout(logoutToken);
    }

    private String postLoginUrl(String key, String value) {
        return UriComponentsBuilder.fromUriString(postLoginRedirect).queryParam(key, value).build().encode()
                .toUriString();
    }

    private static ResponseEntity<Void> redirect(String url) {
        return ResponseEntity.status(HttpStatus.FOUND).header(HttpHeaders.LOCATION, URI.create(url).toString())
                .header(HttpHeaders.CACHE_CONTROL, "no-store").build();
    }

    public record ExchangeBody(@NotBlank String code) {
    }
}
