package vn.hsr.ticket.identity.auth.infrastructure.web;

import jakarta.validation.Valid;
import java.util.UUID;
import org.springframework.http.HttpStatus;
import org.springframework.security.core.annotation.AuthenticationPrincipal;
import org.springframework.security.oauth2.jwt.Jwt;
import org.springframework.web.bind.annotation.PutMapping;
import org.springframework.web.bind.annotation.RequestBody;
import org.springframework.web.bind.annotation.RequestMapping;
import org.springframework.web.bind.annotation.ResponseStatus;
import org.springframework.web.bind.annotation.RestController;
import vn.hsr.ticket.identity.auth.api.AuthApi;
import vn.hsr.ticket.identity.auth.api.ChangePasswordCommand;
import vn.hsr.ticket.identity.auth.infrastructure.web.AuthDtos.ChangePasswordBody;

/** Đặt hoặc đổi mật khẩu của chính mình (CLAUDE.md mục 8.1). Thành công thì mọi phiên bị thu hồi. */
@RestController
@RequestMapping("/api/v1/me/password")
public class MePasswordController {

    private final AuthApi auth;

    public MePasswordController(AuthApi auth) {
        this.auth = auth;
    }

    @PutMapping
    @ResponseStatus(HttpStatus.NO_CONTENT)
    public void change(@AuthenticationPrincipal Jwt jwt, @Valid @RequestBody ChangePasswordBody body) {
        auth.changePassword(new ChangePasswordCommand(UUID.fromString(jwt.getSubject()), body.currentPassword(),
                body.otp(), body.newPassword()));
    }
}
