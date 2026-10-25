package vn.hsr.ticket.identity.session.infrastructure.web;

import java.util.UUID;
import org.slf4j.Logger;
import org.slf4j.LoggerFactory;
import org.springframework.http.HttpStatus;
import org.springframework.security.core.Authentication;
import org.springframework.web.bind.annotation.PathVariable;
import org.springframework.web.bind.annotation.PostMapping;
import org.springframework.web.bind.annotation.RequestMapping;
import org.springframework.web.bind.annotation.ResponseStatus;
import org.springframework.web.bind.annotation.RestController;
import vn.hsr.ticket.identity.session.api.SessionApi;

/**
 * Thu hồi một phiên từ fraud hoặc vận hành (CLAUDE.md mục 8.3). Người gọi xác thực bằng chứng chỉ client, quyền ở
 * {@code identity.internal.session-revoke-callers}. Idempotent: phiên không tồn tại hoặc đã thu hồi vẫn trả 204.
 */
@RestController
@RequestMapping("/internal/v1/sessions")
public class InternalSessionsController {

    private static final Logger LOG = LoggerFactory.getLogger(InternalSessionsController.class);

    private final SessionApi sessions;

    public InternalSessionsController(SessionApi sessions) {
        this.sessions = sessions;
    }

    @PostMapping("/{sid}/revoke")
    @ResponseStatus(HttpStatus.NO_CONTENT)
    public void revoke(@PathVariable("sid") UUID sid, Authentication caller) {
        // TODO(audit): đưa danh tính người gọi vào identity.session.revoked.v1; hiện chỉ ghi log.
        LOG.info("Thu hồi phiên từ API nội bộ: sid={} caller={}", sid, caller.getName());
        sessions.revoke(sid, "ADMIN");
    }
}
