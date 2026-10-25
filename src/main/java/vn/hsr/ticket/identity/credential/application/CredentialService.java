package vn.hsr.ticket.identity.credential.application;

import java.time.Clock;
import java.time.Duration;
import java.util.UUID;
import java.util.concurrent.Semaphore;
import java.util.concurrent.TimeUnit;
import vn.hsr.ticket.identity.credential.api.CredentialApi;
import vn.hsr.ticket.identity.credential.api.PasswordHash;
import vn.hsr.ticket.identity.credential.domain.CredentialRepository;
import vn.hsr.ticket.identity.credential.domain.LoginThrottlePort;
import vn.hsr.ticket.identity.credential.domain.PasswordCredential;
import vn.hsr.ticket.identity.credential.domain.PasswordHasherPort;
import vn.hsr.ticket.identity.shared.kernel.DomainException;
import vn.hsr.ticket.identity.shared.kernel.IdentityError;
import vn.hsr.ticket.identity.shared.port.UnitOfWorkPort;

/**
 * Mật khẩu khách (CLAUDE.md mục 6, 10.5): tối thiểu 10 ký tự, Argon2id, khoá 15 phút sau 5 lần sai, băm chạy trên
 * bulkhead giới hạn để login storm không làm nghẽn cả service (mục 10.2).
 * TODO(breached): kiểm tra danh sách mật khẩu bị lộ ({@code checkBreached} trong policy).
 */
public class CredentialService implements CredentialApi {

    static final int MIN_LENGTH = 10;
    static final int MAX_LENGTH = 128;
    static final int MAX_FAILURES = 5;
    static final Duration LOCK_DURATION = Duration.ofMinutes(15);
    static final long QUEUE_WAIT_MS = 2000;
    static final String DUMMY_ENCODED_SEED = "dummy-password-for-timing";

    private final CredentialRepository repository;
    private final PasswordHasherPort hasher;
    private final LoginThrottlePort throttle;
    private final UnitOfWorkPort unitOfWork;
    private final Clock clock;
    private final Semaphore bulkhead;
    private volatile String dummyHash;

    public CredentialService(CredentialRepository repository, PasswordHasherPort hasher, LoginThrottlePort throttle,
                             UnitOfWorkPort unitOfWork, Clock clock, int hashConcurrency) {
        this.repository = repository;
        this.hasher = hasher;
        this.throttle = throttle;
        this.unitOfWork = unitOfWork;
        this.clock = clock;
        this.bulkhead = new Semaphore(Math.max(1, hashConcurrency));
    }

    @Override
    public PasswordHash hash(String rawPassword) {
        if (rawPassword == null || rawPassword.length() < MIN_LENGTH || rawPassword.length() > MAX_LENGTH
                || rawPassword.isBlank()) {
            throw new DomainException(IdentityError.VALIDATION_FAILED,
                    "Mật khẩu phải từ " + MIN_LENGTH + " đến " + MAX_LENGTH + " ký tự");
        }
        String encoded = withPermit(() -> hasher.hash(rawPassword));
        return new PasswordHash(encoded, hasher.currentParamsVersion());
    }

    @Override
    public void store(UUID userId, PasswordHash hash) {
        repository.savePassword(new PasswordCredential(userId, hash.encoded(), hash.paramsVersion(), false,
                clock.instant()));
    }

    @Override
    public boolean hasPassword(UUID userId) {
        return repository.findPassword(userId).isPresent();
    }

    @Override
    public void deleteAll(UUID userId) {
        // TODO(pin): xoá credential_pin khi có giai đoạn ví.
        repository.deletePassword(userId);
        throttle.unlock(userId);
    }

    @Override
    public void unlock(UUID userId) {
        throttle.unlock(userId);
    }

    @Override
    public boolean verify(UUID userId, String rawPassword) {
        throttle.lockRemaining(userId).ifPresent(remaining -> {
            throw new DomainException(IdentityError.ACCOUNT_LOCKED, null, Math.max(1, remaining.toSeconds()));
        });
        var credential = repository.findPassword(userId).orElse(null);
        if (credential == null) {
            burn(rawPassword);
            return false;
        }
        boolean ok = withPermit(() -> hasher.matches(rawPassword, credential.hash()));
        if (!ok) {
            if (throttle.recordFailure(userId, LOCK_DURATION) >= MAX_FAILURES) {
                throttle.lock(userId, LOCK_DURATION);
            }
            return false;
        }
        throttle.reset(userId);
        if (credential.paramsVersion() < hasher.currentParamsVersion()) {
            PasswordHash upgraded = hash(rawPassword);
            unitOfWork.run(() -> store(userId, upgraded));
        }
        return true;
    }

    @Override
    public void burn(String rawPassword) {
        String target = dummyHash;
        if (target == null) {
            target = withPermit(() -> hasher.hash(DUMMY_ENCODED_SEED));
            dummyHash = target;
        }
        String toCompare = target;
        withPermit(() -> hasher.matches(rawPassword == null ? "" : rawPassword, toCompare));
    }

    private <T> T withPermit(java.util.function.Supplier<T> work) {
        boolean acquired;
        try {
            acquired = bulkhead.tryAcquire(QUEUE_WAIT_MS, TimeUnit.MILLISECONDS);
        } catch (InterruptedException e) {
            Thread.currentThread().interrupt();
            throw new DomainException(IdentityError.RATE_LIMITED, null, 5L);
        }
        if (!acquired) {
            throw new DomainException(IdentityError.RATE_LIMITED, null, 5L);
        }
        try {
            return work.get();
        } finally {
            bulkhead.release();
        }
    }
}
