package vn.hsr.ticket.identity.session.infrastructure.web;

import java.time.Instant;
import java.util.List;
import java.util.UUID;
import org.springframework.http.HttpStatus;
import org.springframework.security.core.annotation.AuthenticationPrincipal;
import org.springframework.security.oauth2.jwt.Jwt;
import org.springframework.web.bind.annotation.DeleteMapping;
import org.springframework.web.bind.annotation.GetMapping;
import org.springframework.web.bind.annotation.PathVariable;
import org.springframework.web.bind.annotation.RequestMapping;
import org.springframework.web.bind.annotation.ResponseStatus;
import org.springframework.web.bind.annotation.RestController;
import vn.hsr.ticket.identity.session.api.SessionApi;
import vn.hsr.ticket.identity.shared.kernel.DomainException;
import vn.hsr.ticket.identity.shared.kernel.IdentityError;

/** "Thiết bị của tôi" (CLAUDE.md mục 8.1): xem và đăng xuất các phiên của chính người dùng đang đăng nhập. */
@RestController
@RequestMapping("/api/v1/me/sessions")
public class MySessionsController {

    private final SessionApi sessions;

    public MySessionsController(SessionApi sessions) {
        this.sessions = sessions;
    }

    @GetMapping
    public List<SessionResponse> list(@AuthenticationPrincipal Jwt jwt) {
        UUID currentSid = UUID.fromString(jwt.getClaimAsString("sid"));
        return sessions.listActive(UUID.fromString(jwt.getSubject())).stream()
                .map(s -> new SessionResponse(s.id(), s.channel(), s.deviceRef(), s.createdAt(), s.expiresAt(),
                        s.id().equals(currentSid)))
                .toList();
    }

    @DeleteMapping("/{sid}")
    @ResponseStatus(HttpStatus.NO_CONTENT)
    public void revoke(@AuthenticationPrincipal Jwt jwt, @PathVariable("sid") UUID sid) {
        UUID userId = UUID.fromString(jwt.getSubject());
        // Phiên của người khác trả 404 như phiên không tồn tại, để không lộ sự tồn tại của sid.
        sessions.findActive(sid).filter(s -> s.userId().equals(userId))
                .orElseThrow(() -> new DomainException(IdentityError.NOT_FOUND));
        sessions.revoke(sid, "LOGOUT");
    }

    public record SessionResponse(UUID sessionId, String channel, String deviceRef, Instant createdAt,
                                  Instant expiresAt, boolean current) {
    }
}
