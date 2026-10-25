package vn.hsr.ticket.identity.session.application;

import java.time.Clock;
import java.time.Duration;
import java.time.Instant;
import java.util.Comparator;
import java.util.List;
import java.util.Optional;
import java.util.UUID;
import vn.hsr.ticket.identity.session.api.OpenSessionCommand;
import vn.hsr.ticket.identity.session.api.SessionApi;
import vn.hsr.ticket.identity.session.api.SessionRevokedPayload;
import vn.hsr.ticket.identity.session.api.SessionView;
import vn.hsr.ticket.identity.session.domain.AuthSession;
import vn.hsr.ticket.identity.session.domain.SessionDenylistPort;
import vn.hsr.ticket.identity.session.domain.SessionRepository;
import vn.hsr.ticket.identity.shared.kernel.Topics;
import vn.hsr.ticket.identity.shared.kernel.Ulid;
import vn.hsr.ticket.identity.shared.port.OutboxPort;
import vn.hsr.ticket.identity.shared.port.UnitOfWorkPort;

public class SessionService implements SessionApi {

    private final SessionRepository repository;
    private final SessionDenylistPort denylist;
    private final OutboxPort outbox;
    private final UnitOfWorkPort unitOfWork;
    private final Clock clock;
    private final Duration accessTokenTtl;

    public SessionService(SessionRepository repository, SessionDenylistPort denylist, OutboxPort outbox,
                          UnitOfWorkPort unitOfWork, Clock clock, Duration accessTokenTtl) {
        this.repository = repository;
        this.denylist = denylist;
        this.outbox = outbox;
        this.unitOfWork = unitOfWork;
        this.clock = clock;
        this.accessTokenTtl = accessTokenTtl;
    }

    @Override
    public SessionView open(OpenSessionCommand command) {
        Instant now = clock.instant();
        AuthSession session = new AuthSession(Ulid.next(clock), command.tenantId(), command.userId(),
                command.channel(), command.deviceRef(), command.authMethods(), command.authLevel(), now,
                now.plus(command.lifetime()), null, null);
        return toView(unitOfWork.execute(() -> repository.save(session)));
    }

    @Override
    public Optional<SessionView> findActive(UUID sessionId) {
        if (denylist.isSessionDenied(sessionId)) {
            return Optional.empty();
        }
        return repository.findById(sessionId).filter(s -> s.isActive(clock.instant())).map(SessionService::toView);
    }

    @Override
    public boolean isTokenRevoked(UUID sessionId, UUID userId, Instant issuedAt) {
        return denylist.isSessionDenied(sessionId)
                || denylist.userDeniedSince(userId).map(mark -> !issuedAt.isAfter(mark)).orElse(false);
    }

    @Override
    public List<SessionView> listActive(UUID userId) {
        Instant now = clock.instant();
        return repository.findActiveByUser(userId).stream().filter(s -> s.isActive(now))
                .sorted(Comparator.comparing(AuthSession::createdAt).reversed()).map(SessionService::toView).toList();
    }

    @Override
    public Optional<Instant> userRevokedSince(UUID userId) {
        return denylist.userDeniedSince(userId);
    }

    @Override
    public void revoke(UUID sessionId, String reason) {
        unitOfWork.run(() -> repository.findById(sessionId).ifPresent(session -> revokeInternal(session, reason)));
    }

    @Override
    public void revokeAll(UUID userId, String reason) {
        unitOfWork.run(() -> {
            // Đặt mốc trước: chặn cả token của người dùng không còn phiên nào (ví dụ vô hiệu tài khoản).
            denylist.denyUser(userId, clock.instant(), accessTokenTtl);
            repository.findActiveByUser(userId).forEach(s -> revokeInternal(s, reason));
        });
    }

    @Override
    public int revokeChannel(UUID userId, String channel, Instant openedBefore, String reason) {
        return unitOfWork.execute(() -> {
            Instant now = clock.instant();
            List<AuthSession> targets = repository.findActiveByUser(userId).stream()
                    .filter(s -> s.isActive(now) && channel.equals(s.channel()) && !s.createdAt().isAfter(openedBefore))
                    .toList();
            targets.forEach(s -> revokeInternal(s, reason));
            return targets.size();
        });
    }

    private void revokeInternal(AuthSession session, String reason) {
        Instant now = clock.instant();
        if (session.revokedAt() != null) {
            return;
        }
        session.revoke(now, reason);
        repository.save(session);
        denylist.denySession(session.id(), accessTokenTtl);
        outbox.append(OutboxPort.OutboxMessage.of("AuthSession", session.id().toString(), Topics.SESSION_REVOKED,
                "SessionRevoked", new SessionRevokedPayload(session.id(), session.userId(), reason, now)));
    }

    private static SessionView toView(AuthSession s) {
        return new SessionView(s.id(), s.userId(), s.tenantId(), s.channel(), s.deviceRef(), s.authMethods(),
                s.authLevel(), s.createdAt(), s.expiresAt());
    }
}
