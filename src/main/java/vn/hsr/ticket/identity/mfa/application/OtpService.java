package vn.hsr.ticket.identity.mfa.application;

import java.security.MessageDigest;
import java.security.SecureRandom;
import java.time.Clock;
import java.time.Duration;
import java.time.Instant;
import vn.hsr.ticket.identity.mfa.api.MfaApi;
import vn.hsr.ticket.identity.mfa.api.OtpIssued;
import vn.hsr.ticket.identity.mfa.domain.OtpPolicy;
import vn.hsr.ticket.identity.mfa.api.OtpPurpose;
import vn.hsr.ticket.identity.mfa.api.OtpRecipient;
import vn.hsr.ticket.identity.mfa.domain.OtpChannels;
import vn.hsr.ticket.identity.mfa.domain.OtpRecord;
import vn.hsr.ticket.identity.mfa.domain.OtpSenderPort;
import vn.hsr.ticket.identity.mfa.domain.OtpStorePort;
import vn.hsr.ticket.identity.shared.kernel.DomainException;
import vn.hsr.ticket.identity.shared.kernel.IdentityError;
import vn.hsr.ticket.identity.shared.port.PiiCipherPort;
import vn.hsr.ticket.identity.shared.port.RateLimiterPort;

public class OtpService implements MfaApi {

    private final OtpStorePort store;
    private final OtpSenderPort sender;
    private final PiiCipherPort cipher;
    private final RateLimiterPort rateLimiter;
    private final OtpPolicy policy;
    private final OtpChannels channels;
    private final Clock clock;
    private final SecureRandom random = new SecureRandom();

    public OtpService(OtpStorePort store, OtpSenderPort sender, PiiCipherPort cipher, RateLimiterPort rateLimiter,
                      OtpPolicy policy, OtpChannels channels, Clock clock) {
        this.store = store;
        this.sender = sender;
        this.cipher = cipher;
        this.rateLimiter = rateLimiter;
        this.policy = policy;
        this.channels = channels;
        this.clock = clock;
    }

    @Override
    public OtpIssued requestOtp(String key, OtpRecipient to, OtpPurpose purpose) {
        store.lockRemaining(key, purpose).ifPresent(left -> {
            throw new DomainException(IdentityError.OTP_LOCKED, null, left.toSeconds());
        });
        Instant now = clock.instant();
        var existing = store.get(key, purpose);
        if (existing.isPresent()) {
            Instant resendAt = existing.get().issuedAt().plus(policy.resendCooldown());
            if (now.isBefore(resendAt)) {
                throw new DomainException(IdentityError.RATE_LIMITED, null,
                        Duration.between(now, resendAt).toSeconds() + 1);
            }
        }
        if (!rateLimiter.tryAcquire("otp-send:" + purpose + ":" + key, policy.maxSendsPerHour(),
                Duration.ofHours(1))) {
            throw new DomainException(IdentityError.RATE_LIMITED, null, 3600L);
        }
        String code = generate();
        // Lưu trước khi giao lệnh gửi: mã đã tới tay người dùng thì chắc chắn kiểm tra được. Giao lệnh lỗi thì xoá bản ghi
        // để người dùng không bị cooldown chặn gửi lại.
        store.put(key, purpose, new OtpRecord(hash(key, purpose, code), now, now.plus(policy.ttl())), policy.ttl());
        try {
            sender.send(to, channels.forRecipient(to), code, purpose, policy.ttl());
        } catch (RuntimeException e) {
            store.delete(key, purpose);
            throw e;
        }
        return new OtpIssued(now.plus(policy.ttl()), (int) policy.resendCooldown().toSeconds());
    }

    @Override
    public void verifyOtp(String key, OtpPurpose purpose, String code) {
        store.lockRemaining(key, purpose).ifPresent(left -> {
            throw new DomainException(IdentityError.OTP_LOCKED, null, left.toSeconds());
        });
        OtpRecord record = store.get(key, purpose).orElseThrow(() -> new DomainException(IdentityError.OTP_INVALID));
        // Kiểm tra và xoá nguyên tử: hai request song song cùng mã đúng thì chỉ một request thành công.
        if (clock.instant().isAfter(record.expiresAt()) || code == null
                || !store.consumeIfMatches(key, purpose, hash(key, purpose, code))) {
            fail(key, purpose);
            return;
        }
        store.resetFailures(key, purpose);
    }

    private void fail(String key, OtpPurpose purpose) {
        int failures = store.incrementFailures(key, purpose, policy.lockDuration());
        if (failures >= policy.maxAttempts()) {
            store.delete(key, purpose);
            store.lock(key, purpose, policy.lockDuration());
            throw new DomainException(IdentityError.OTP_LOCKED, null, policy.lockDuration().toSeconds());
        }
        throw new DomainException(IdentityError.OTP_INVALID);
    }

    private String generate() {
        int bound = (int) Math.pow(10, policy.length());
        return String.format("%0" + policy.length() + "d", random.nextInt(bound));
    }

    private byte[] hash(String key, OtpPurpose purpose, String code) {
        return cipher.blindIndex("otp:" + purpose, key + ":" + code);
    }
}
