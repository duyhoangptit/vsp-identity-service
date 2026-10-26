package vn.hsr.ticket.identity.staffbroker.infrastructure.web;

import java.util.UUID;
import org.springframework.security.core.annotation.AuthenticationPrincipal;
import org.springframework.security.oauth2.jwt.Jwt;
import org.springframework.web.bind.annotation.PostMapping;
import org.springframework.web.bind.annotation.RequestMapping;
import org.springframework.web.bind.annotation.RestController;
import vn.hsr.ticket.identity.staffbroker.api.StaffBrokerApi;

/**
 * Xác thực lại cho thao tác nhạy cảm của nhân viên (CLAUDE.md mục 8.2, policy {@code stepUp.maxAge}). SPA gọi khi
 * nhận IDN-4034, chuyển trình duyệt tới {@code authorizationUrl}; callback SSO trả mã một lần như đăng nhập, đổi qua
 * {@code POST /backoffice/v1/auth/sso/exchange} lấy token có {@code auth_time} mới cho cùng phiên.
 */
@RestController
@RequestMapping("/backoffice/v1/auth/step-up")
public class StaffStepUpController {

    private final StaffBrokerApi broker;

    public StaffStepUpController(StaffBrokerApi broker) {
        this.broker = broker;
    }

    @PostMapping
    public StepUpResponse begin(@AuthenticationPrincipal Jwt jwt) {
        return new StepUpResponse(broker.beginStepUp(UUID.fromString(jwt.getClaimAsString("sid")),
                UUID.fromString(jwt.getSubject())));
    }

    public record StepUpResponse(String authorizationUrl) {
    }
}
