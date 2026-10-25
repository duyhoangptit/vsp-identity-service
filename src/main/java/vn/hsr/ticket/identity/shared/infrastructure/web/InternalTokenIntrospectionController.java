package vn.hsr.ticket.identity.shared.infrastructure.web;

import jakarta.validation.Valid;
import jakarta.validation.constraints.NotBlank;
import java.time.Instant;
import java.util.LinkedHashMap;
import java.util.Map;
import org.springframework.http.CacheControl;
import org.springframework.http.ResponseEntity;
import org.springframework.security.oauth2.jwt.Jwt;
import org.springframework.security.oauth2.jwt.JwtException;
import org.springframework.web.bind.annotation.PostMapping;
import org.springframework.web.bind.annotation.RequestBody;
import org.springframework.web.bind.annotation.RequestMapping;
import org.springframework.web.bind.annotation.RestController;
import vn.hsr.ticket.identity.shared.infrastructure.security.DependencyUnavailableAuthenticationException;
import vn.hsr.ticket.identity.shared.infrastructure.security.TenantJwtDecoders;
import vn.hsr.ticket.identity.shared.kernel.DomainException;
import vn.hsr.ticket.identity.shared.kernel.IdentityError;

/**
 * Phương án dự phòng khi gateway không tự verify được access token (CLAUDE.md mục 8.3), theo tinh thần RFC 7662: token
 * không hợp lệ, hết hạn hoặc đã thu hồi chỉ trả {@code {"active": false}}; hợp lệ thì trả các claim của token (không
 * có PII). Dùng đúng bộ giải mã của resource server ({@link TenantJwtDecoders}). Không kiểm được thu hồi (Redis lỗi)
 * thì 503 IDN-5031, không trả {@code active}. Người gọi xác thực bằng chứng chỉ client, quyền ở
 * {@code identity.internal.introspect-callers}. Không log token.
 */
@RestController
@RequestMapping("/internal/v1/tokens")
public class InternalTokenIntrospectionController {

    private final TenantJwtDecoders decoders;

    public InternalTokenIntrospectionController(TenantJwtDecoders decoders) {
        this.decoders = decoders;
    }

    @PostMapping("/introspect")
    public ResponseEntity<Map<String, Object>> introspect(@Valid @RequestBody IntrospectBody body) {
        Jwt jwt;
        try {
            jwt = decoders.decoderFor(body.token()).decode(body.token());
        } catch (DependencyUnavailableAuthenticationException e) {
            throw new DomainException(IdentityError.DEPENDENCY_UNAVAILABLE);
        } catch (JwtException | IllegalArgumentException e) {
            return respond(Map.of("active", false));
        } catch (DomainException e) {
            // Tenant lạ hoặc đã vô hiệu (requireByCode ném NOT_FOUND).
            if (e.error() == IdentityError.DEPENDENCY_UNAVAILABLE) {
                throw e;
            }
            return respond(Map.of("active", false));
        }
        Map<String, Object> result = new LinkedHashMap<>();
        result.put("active", true);
        jwt.getClaims().forEach((name, value) -> result.put(name, value instanceof Instant at ? at.getEpochSecond() : value));
        return respond(result);
    }

    private static ResponseEntity<Map<String, Object>> respond(Map<String, Object> body) {
        return ResponseEntity.ok().cacheControl(CacheControl.noStore()).body(body);
    }

    public record IntrospectBody(@NotBlank String token) {

        @Override
        public String toString() {
            return "IntrospectBody[]";
        }
    }
}
