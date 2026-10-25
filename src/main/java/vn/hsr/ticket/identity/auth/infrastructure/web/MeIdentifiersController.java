package vn.hsr.ticket.identity.auth.infrastructure.web;

import jakarta.validation.Valid;
import jakarta.validation.constraints.NotBlank;
import jakarta.validation.constraints.NotNull;
import jakarta.validation.constraints.Size;
import java.time.Instant;
import java.util.UUID;
import org.springframework.http.HttpStatus;
import org.springframework.security.core.annotation.AuthenticationPrincipal;
import org.springframework.security.oauth2.jwt.Jwt;
import org.springframework.web.bind.annotation.PostMapping;
import org.springframework.web.bind.annotation.RequestBody;
import org.springframework.web.bind.annotation.RequestMapping;
import org.springframework.web.bind.annotation.ResponseStatus;
import org.springframework.web.bind.annotation.RestController;
import vn.hsr.ticket.identity.account.api.ContactType;
import vn.hsr.ticket.identity.auth.api.IdentifierChangeApi;
import vn.hsr.ticket.identity.auth.infrastructure.web.AuthDtos.OtpIssuedResponse;

/**
 * Thêm hoặc đổi SĐT/email của chính mình (CLAUDE.md mục 8.1): {@code /otp} gửi mã tới giá trị mới, rồi gửi lại cùng
 * giá trị kèm mã để xác nhận. Token phải có {@code auth_time} trong 10 phút gần nhất, nếu không trả IDN-4034.
 */
@RestController
@RequestMapping("/api/v1/me/identifiers")
public class MeIdentifiersController {

    private final IdentifierChangeApi identifiers;

    public MeIdentifiersController(IdentifierChangeApi identifiers) {
        this.identifiers = identifiers;
    }

    @PostMapping("/otp")
    public OtpIssuedResponse requestOtp(@AuthenticationPrincipal Jwt jwt, @Valid @RequestBody ContactOtpBody body) {
        var issued = identifiers.requestOtp(UUID.fromString(jwt.getSubject()), authTime(jwt), body.type(),
                body.value());
        return new OtpIssuedResponse(issued.expiresAt(), issued.resendAfterSeconds());
    }

    @PostMapping
    @ResponseStatus(HttpStatus.NO_CONTENT)
    public void change(@AuthenticationPrincipal Jwt jwt, @Valid @RequestBody ChangeBody body) {
        identifiers.change(UUID.fromString(jwt.getSubject()), authTime(jwt), body.type(), body.value(), body.otp());
    }

    private static Instant authTime(Jwt jwt) {
        Object value = jwt.getClaim("auth_time");
        return value instanceof Number seconds ? Instant.ofEpochSecond(seconds.longValue()) : null;
    }

    public record ContactOtpBody(@NotNull ContactType type, @NotBlank @Size(max = 254) String value) {

        @Override
        public String toString() {
            return "ContactOtpBody[type=" + type + "]";
        }
    }

    public record ChangeBody(@NotNull ContactType type, @NotBlank @Size(max = 254) String value,
                             @NotBlank @Size(max = 10) String otp) {

        @Override
        public String toString() {
            return "ChangeBody[type=" + type + "]";
        }
    }
}
