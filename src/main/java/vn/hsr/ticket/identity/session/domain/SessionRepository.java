package vn.hsr.ticket.identity.session.domain;

import java.util.List;
import java.util.Optional;
import java.util.UUID;

public interface SessionRepository {

    AuthSession save(AuthSession session);

    Optional<AuthSession> findById(UUID id);

    /** Phiên còn hiệu lực của người dùng (chưa thu hồi, chưa hết hạn). */
    List<AuthSession> findActiveByUser(UUID userId);
}
