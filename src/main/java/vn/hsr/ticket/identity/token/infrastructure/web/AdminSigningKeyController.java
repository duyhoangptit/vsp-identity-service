package vn.hsr.ticket.identity.token.infrastructure.web;

import jakarta.validation.Valid;
import jakarta.validation.constraints.NotBlank;
import java.util.List;
import org.springframework.http.HttpStatus;
import org.springframework.security.core.annotation.AuthenticationPrincipal;
import org.springframework.security.oauth2.jwt.Jwt;
import org.springframework.web.bind.annotation.GetMapping;
import org.springframework.web.bind.annotation.PathVariable;
import org.springframework.web.bind.annotation.PostMapping;
import org.springframework.web.bind.annotation.RequestBody;
import org.springframework.web.bind.annotation.RequestMapping;
import org.springframework.web.bind.annotation.ResponseStatus;
import org.springframework.web.bind.annotation.RestController;
import vn.hsr.ticket.identity.shared.infrastructure.security.AdminPermissionGuard;
import vn.hsr.ticket.identity.token.api.SigningKeyAdminApi;
import vn.hsr.ticket.identity.token.api.SigningKeyAdminApi.SigningKeyView;

/**
 * Khoá ký theo realm (CLAUDE.md mục 5.4, 8.2). Cần permission {@code identity.key.rotate}; xoay khoá cần thêm step-up.
 * Xoay chỉ bắt đầu vòng đời (PENDING), khoá mới ký sau thời gian chờ cache JWKS; job chuyển trạng thái.
 */
@RestController
@RequestMapping("/api/v1/admin/signing-keys")
public class AdminSigningKeyController {

    private final SigningKeyAdminApi keys;
    private final AdminPermissionGuard guard;

    public AdminSigningKeyController(SigningKeyAdminApi keys, AdminPermissionGuard guard) {
        this.keys = keys;
        this.guard = guard;
    }

    @GetMapping("/{tenant}")
    public List<SigningKeyView> list(@AuthenticationPrincipal Jwt jwt, @PathVariable("tenant") String tenant) {
        guard.require(jwt, AdminPermissionGuard.KEY_ROTATE);
        return keys.list(tenant);
    }

    @PostMapping("/rotate")
    @ResponseStatus(HttpStatus.CREATED)
    public SigningKeyView rotate(@AuthenticationPrincipal Jwt jwt, @Valid @RequestBody RotateBody body) {
        return keys.rotate(body.tenant(), guard.requireRecent(jwt, AdminPermissionGuard.KEY_ROTATE));
    }

    public record RotateBody(@NotBlank String tenant) {
    }
}
