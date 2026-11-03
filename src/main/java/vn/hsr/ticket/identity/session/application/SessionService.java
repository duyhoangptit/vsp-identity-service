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
import vn.hsr.ticket.identity.session.api.SessionPurgeResult;
import vn.hsr.ticket.identity.session.api.SessionRevokedPayload;
import vn.hsr.ticket.identity.session.api.SessionView;
import vn.hsr.ticket.identity.session.domain.AuthSession;
import vn.hsr.ticket.identity.session.domain.SessionDenylistPort;
import vn.hsr.ticket.identity.session.domain.SessionPolicy;
import vn.hsr.ticket.identity.session.domain.SessionPolicyPort;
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
    private final SessionPolicyPort policies;

    public SessionService(SessionRepository repository, SessionDenylistPort denylist, OutboxPort outbox,
                          UnitOfWorkPort unitOfWork, Clock clock, Duration accessTokenTtl,
                          SessionPolicyPort policies) {
        this.policies = policies;
        this.repository = repository;
        this.denylist = denylist;
        this.outbox = outbox;
        this.unitOfWork = unitOfWork;
        this.clock = clock;
        this.accessTokenTtl = accessTokenTtl;
    }

    @Override
    public SessionPurgeResult purge(Duration retention, Duration anonymizeAfter, int batchSize, int maxBatches) {
        Instant now = clock.instant();
        Instant expiredCutoff = now.minus(retention);
        Instant anonymizeCutoff = now.minus(anonymizeAfter);
        Batches deleted = inBatches(() -> repository.deleteExpiredBefore(expiredCutoff, batchSize), batchSize,
                maxBatches);
        Batches anonymized = inBatches(() -> repository.anonymizeCreatedBefore(anonymizeCutoff, batchSize), batchSize,
                maxBatches);
        return new SessionPurgeResult(deleted.rows(), anonymized.rows(), deleted.complete() && anonymized.complete());
    }

    private record Batches(int rows, boolean complete) {
    }

    /** Chạy {@code batch} (mỗi lần một transaction) tới khi một lô thiếu dòng hoặc đủ {@code maxBatches} lô. */
    private Batches inBatches(java.util.function.IntSupplier batch, int batchSize, int maxBatches) {
        int total = 0;
        for (int i = 0; i < maxBatches; i++) {
            int n = unitOfWork.execute(batch::getAsInt);
            total += n;
            if (n < batchSize) {
                return new Batches(total, true);
            }
        }
        return new Batches(total, false);
    }

    @Override
    public SessionView open(OpenSessionCommand command) {
        Instant now = clock.instant();
        AuthSession session = new AuthSession(Ulid.next(clock), command.tenantId(), command.userId(),
                command.channel(), command.deviceRef(), command.authMethods(), command.authLevel(), now,
                now.plus(command.lifetime()), null, null, now, now, command.scope(), command.userDeviceId());
        return toView(unitOfWork.execute(() -> {
            AuthSession saved = repository.save(session);
            enforceLimit(command.userId(), saved, policies.forTenant(command.tenantId()));
            return saved;
        }));
    }

    /** Vượt giới hạn phiên của realm thì thu hồi các phiên cũ nhất (không bao giờ thu hồi phiên vừa mở). */
    private void enforceLimit(UUID userId, AuthSession opened, SessionPolicy policy) {
        Instant now = clock.instant();
        List<AuthSession> others = repository.findActiveByUser(userId).stream()
                .filter(s -> s.isActive(now) && !s.id().equals(opened.id()))
                .sorted(Comparator.comparing(AuthSession::createdAt).thenComparing(AuthSession::id))
                .toList();
        int excess = others.size() + 1 - policy.maxActivePerUser();
        others.stream().limit(Math.max(0, excess)).forEach(s -> revokeInternal(s, "SESSION_LIMIT"));
    }

    @Override
    public Optional<SessionView> resume(UUID sessionId) {
        if (denylist.isSessionDenied(sessionId)) {
            return Optional.empty();
        }
        Instant now = clock.instant();
        AuthSession session = repository.findById(sessionId).filter(s -> s.isActive(now)).orElse(null);
        if (session == null) {
            return Optional.empty();
        }
        Duration idle = policies.forTenant(session.tenantId()).idleTimeout();
        if (idle == null) {
            // Realm không giới hạn idle (khách): chỉ đọc, không ghi DB.
            return Optional.of(toView(session));
        }
        if (session.isIdle(now, idle)) {
            // Thu hồi và sự kiện session.revoked phải cùng transaction (outbox).
            unitOfWork.run(() -> revokeInternal(session, "EXPIRED"));
            return Optional.empty();
        }
        repository.touch(session.id(), now);
        return Optional.of(toView(session));
    }

    @Override
    public boolean reauthenticate(UUID sessionId) {
        return !denylist.isSessionDenied(sessionId) && repository.reauthenticate(sessionId, clock.instant());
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

    @Override
    public int revokeDevice(UUID userId, UUID userDeviceId, String reason) {
        return unitOfWork.execute(() -> {
            List<AuthSession> targets = repository.findActiveByDevice(userId, userDeviceId, clock.instant());
            targets.forEach(s -> revokeInternal(s, reason));
            return targets.size();
        });
    }

    @Override
    public void detachDevices(UUID userId) {
        unitOfWork.run(() -> repository.detachDevices(userId));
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
                s.authLevel(), s.createdAt(), s.expiresAt(), s.authenticatedAt(), s.scope(), s.userDeviceId());
    }
}
