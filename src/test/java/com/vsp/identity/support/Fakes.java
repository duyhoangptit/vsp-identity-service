package com.vsp.identity.support;

import java.nio.charset.StandardCharsets;
import java.time.Clock;
import java.time.Duration;
import java.time.Instant;
import java.time.ZoneOffset;
import java.util.ArrayList;
import java.util.HashMap;
import java.util.List;
import java.util.Map;
import java.util.Optional;
import java.util.Set;
import java.util.UUID;
import java.util.function.Supplier;
import javax.crypto.Mac;
import javax.crypto.spec.SecretKeySpec;
import com.vsp.identity.account.domain.IdentifierType;
import com.vsp.identity.account.domain.UserAccount;
import com.vsp.identity.account.domain.UserAccountRepository;
import com.vsp.identity.account.domain.UserIdentifier;
import com.vsp.identity.auth.domain.DeviceTrustPort;
import com.vsp.identity.device.domain.DeviceChallenge;
import com.vsp.identity.device.domain.DeviceChallengeStorePort;
import com.vsp.identity.device.domain.DeviceKey;
import com.vsp.identity.device.domain.DeviceRepository;
import com.vsp.identity.device.domain.UserDevice;
import com.vsp.identity.federation.api.FederationApi;
import com.vsp.identity.staffbroker.domain.StaffProfile;
import com.vsp.identity.staffbroker.domain.StaffProfileRepository;
import com.vsp.identity.token.domain.StaffClaims;
import com.vsp.identity.token.domain.StaffClaimsPort;
import com.vsp.identity.federation.api.IdpConfigView;
import com.vsp.identity.auth.domain.MfaChallengeStorePort;
import com.vsp.identity.auth.domain.PendingMfa;
import com.vsp.identity.credential.domain.CredentialRepository;
import com.vsp.identity.credential.domain.LoginThrottlePort;
import com.vsp.identity.credential.domain.PasswordCredential;
import com.vsp.identity.credential.domain.PasswordHasherPort;
import com.vsp.identity.mfa.api.OtpPurpose;
import com.vsp.identity.mfa.domain.OtpRecord;
import com.vsp.identity.mfa.domain.OtpSenderPort;
import com.vsp.identity.mfa.domain.OtpStorePort;
import com.vsp.identity.policy.domain.RealmType;
import com.vsp.identity.rbac.domain.Application;
import com.vsp.identity.rbac.domain.ApplicationRepository;
import com.vsp.identity.rbac.domain.AssignmentStatus;
import com.vsp.identity.rbac.domain.RbacRepository;
import com.vsp.identity.rbac.domain.Role;
import com.vsp.identity.rbac.domain.RoleAssignmentRequest;
import com.vsp.identity.rbac.domain.RoleRepository;
import com.vsp.identity.rbac.domain.UserRole;
import com.vsp.identity.policy.api.TenantPolicy;
import com.vsp.identity.policy.domain.StoredPolicy;
import com.vsp.identity.policy.domain.Tenant;
import com.vsp.identity.policy.domain.TenantPolicyRepository;
import com.vsp.identity.policy.infrastructure.yaml.YamlPolicyParser;
import com.vsp.identity.policy.domain.TenantRepository;
import com.vsp.identity.session.domain.AuthSession;
import com.vsp.identity.account.domain.ConsentCatalogPort;
import com.vsp.identity.account.domain.ConsentPurpose;
import com.vsp.identity.auth.domain.RegistrationTicketPort;
import com.vsp.identity.session.domain.SessionDenylistPort;
import com.vsp.identity.session.domain.SessionRepository;
import com.vsp.identity.shared.kernel.DomainException;
import com.vsp.identity.shared.kernel.IdentityError;
import com.vsp.identity.shared.port.OutboxPort;
import com.vsp.identity.shared.port.PiiCipherPort;
import com.vsp.identity.shared.port.RateLimiterPort;
import com.vsp.identity.shared.port.UnitOfWorkPort;
import com.vsp.identity.token.domain.AccessClaims;
import com.vsp.identity.token.domain.AccessTokenIssuerPort;
import com.vsp.identity.token.domain.RefreshData;
import com.vsp.identity.token.domain.RefreshRotation;
import com.vsp.identity.token.domain.RefreshTokenStorePort;

/** Bản giả trong bộ nhớ của các port, dùng chung cho unit test và test luồng. Không dùng ngoài test. */
public final class Fakes {

    private Fakes() {
    }

    public static final class MutableClock extends Clock {
        private Instant now = Instant.parse("2026-10-19T00:00:00Z");

        public void advance(Duration d) {
            now = now.plus(d);
        }

        @Override
        public java.time.ZoneId getZone() {
            return ZoneOffset.UTC;
        }

        @Override
        public Clock withZone(java.time.ZoneId zone) {
            return this;
        }

        @Override
        public Instant instant() {
            return now;
        }
    }

    public static final class HmacCipher implements PiiCipherPort {
        @Override
        public byte[] blindIndex(String context, String value) {
            try {
                Mac mac = Mac.getInstance("HmacSHA256");
                mac.init(new SecretKeySpec("test-key".getBytes(StandardCharsets.UTF_8), "HmacSHA256"));
                return mac.doFinal((context + "|" + value).getBytes(StandardCharsets.UTF_8));
            } catch (Exception e) {
                throw new IllegalStateException(e);
            }
        }

        @Override
        public EncryptedValue encrypt(String plaintext) {
            return new EncryptedValue(plaintext.getBytes(StandardCharsets.UTF_8), 1);
        }

        @Override
        public String decrypt(byte[] ciphertext, int keyVersion) {
            return new String(ciphertext, StandardCharsets.UTF_8);
        }
    }

    /** Mã và tên nhân viên cho controller/use case cần ghép tên; thêm bằng {@link #put}. */
    public static final class MemoryStaffRefs implements com.vsp.identity.shared.port.StaffRefPort {
        private final Map<UUID, StaffRef> byId = new HashMap<>();

        public MemoryStaffRefs put(UUID userId, String employeeCode, String displayName) {
            byId.put(userId, new StaffRef(userId, employeeCode, displayName));
            return this;
        }

        @Override
        public Map<UUID, StaffRef> refs(java.util.Collection<UUID> userIds) {
            Map<UUID, StaffRef> result = new HashMap<>();
            userIds.stream().filter(byId::containsKey).forEach(id -> result.put(id, byId.get(id)));
            return result;
        }
    }

    /** Danh mục consent cố định: hai mục bắt buộc và một mục tuỳ chọn, tất cả phiên bản "v1". */
    public static final class StaticConsentCatalog implements ConsentCatalogPort {
        public RuntimeException failure;

        @Override
        public List<ConsentPurpose> activePurposes() {
            if (failure != null) {
                throw failure;
            }
            return List.of(new ConsentPurpose("TERMS_OF_SERVICE", true, "v1"),
                    new ConsentPurpose("PRIVACY_POLICY", true, "v1"), new ConsentPurpose("MARKETING", false, "v1"));
        }
    }

    public static final class MemoryTicketStore implements RegistrationTicketPort {
        private final Map<String, String> tickets = new HashMap<>();

        @Override
        public void store(String ticket, String identifierKey, Duration ttl) {
            tickets.put(ticket, identifierKey);
        }

        @Override
        public boolean consume(String ticket, String identifierKey) {
            return identifierKey.equals(tickets.get(ticket)) && tickets.remove(ticket) != null;
        }
    }

    /** Tài nguyên giả có thể hoàn tác: {@link #snapshot()} trả hành động khôi phục về trạng thái lúc chụp. */
    public interface Rollbackable {
        Runnable snapshot();
    }

    public static final class DirectUnitOfWork implements UnitOfWorkPort {
        /** Số transaction ngoài cùng đã mở (lồng nhau không tính, giống REQUIRED của Spring). */
        public int outermostRuns;
        private int depth;
        private final List<Rollbackable> resources = new ArrayList<>();

        /** Đăng ký tài nguyên được hoàn tác khi transaction ngoài cùng ném lỗi (giống rollback của Spring). */
        public void register(Rollbackable... items) {
            resources.addAll(List.of(items));
        }

        @Override
        public <T> T execute(Supplier<T> work) {
            List<Runnable> restores = List.of();
            if (depth == 0) {
                outermostRuns++;
                restores = resources.stream().map(Rollbackable::snapshot).toList();
            }
            depth++;
            try {
                return work.get();
            } catch (RuntimeException e) {
                if (depth == 1) {
                    restores.forEach(Runnable::run);
                }
                throw e;
            } finally {
                depth--;
            }
        }
    }

    public static final class CapturingOutbox implements OutboxPort, Rollbackable {
        public final List<OutboxMessage> messages = new ArrayList<>();
        private String failOnTopic;

        /** Mô phỏng lỗi ghi outbox ở một topic. */
        public void failOn(String topic) {
            this.failOnTopic = topic;
        }

        @Override
        public void append(OutboxMessage message) {
            if (message.topic().equals(failOnTopic)) {
                throw new IllegalStateException("outbox lỗi (giả lập)");
            }
            messages.add(message);
        }

        @Override
        public Runnable snapshot() {
            List<OutboxMessage> copy = new ArrayList<>(messages);
            return () -> {
                messages.clear();
                messages.addAll(copy);
            };
        }

        public long count(String topic) {
            return messages.stream().filter(m -> m.topic().equals(topic)).count();
        }
    }

    public static final class CountingRateLimiter implements RateLimiterPort {
        private final Map<String, Integer> counts = new HashMap<>();

        @Override
        public boolean tryAcquire(String key, int limit, Duration window) {
            return counts.merge(key, 1, Integer::sum) <= limit;
        }
    }

    public static final class CapturingSender implements OtpSenderPort {
        public int sent;
        public String lastCode;
        public String lastPhone;
        public String lastEmail;
        public List<String> lastChannels;

        @Override
        public void send(com.vsp.identity.mfa.api.OtpRecipient to, List<String> channels, String code,
                         OtpPurpose purpose, java.time.Duration ttl) {
            sent++;
            lastPhone = to.phone();
            lastEmail = to.email();
            lastChannels = channels;
            lastCode = code;
        }
    }

    public static final class MemoryOtpStore implements OtpStorePort {
        private final Map<String, OtpRecord> records = new HashMap<>();
        private final Map<String, Integer> failures = new HashMap<>();
        private final Map<String, Duration> locks = new HashMap<>();

        private static String k(String key, OtpPurpose p) {
            return p + ":" + key;
        }

        @Override
        public void put(String key, OtpPurpose purpose, OtpRecord record, Duration ttl) {
            records.put(k(key, purpose), record);
        }

        @Override
        public Optional<OtpRecord> get(String key, OtpPurpose purpose) {
            return Optional.ofNullable(records.get(k(key, purpose)));
        }

        @Override
        public void delete(String key, OtpPurpose purpose) {
            records.remove(k(key, purpose));
        }

        @Override
        public boolean consumeIfMatches(String key, OtpPurpose purpose, byte[] codeHash) {
            OtpRecord record = records.get(k(key, purpose));
            if (locks.containsKey(k(key, purpose)) || record == null
                    || !java.security.MessageDigest.isEqual(record.codeHash(), codeHash)) {
                return false;
            }
            records.remove(k(key, purpose));
            return true;
        }

        @Override
        public int incrementFailures(String key, OtpPurpose purpose, Duration ttl) {
            return failures.merge(k(key, purpose), 1, Integer::sum);
        }

        @Override
        public void resetFailures(String key, OtpPurpose purpose) {
            failures.remove(k(key, purpose));
        }

        @Override
        public void lock(String key, OtpPurpose purpose, Duration duration) {
            locks.put(k(key, purpose), duration);
        }

        @Override
        public Optional<Duration> lockRemaining(String key, OtpPurpose purpose) {
            return Optional.ofNullable(locks.get(k(key, purpose)));
        }
    }

    public static final class MemoryAccountRepository implements UserAccountRepository, Rollbackable {
        private final Map<UUID, UserAccount> byId = new HashMap<>();

        @Override
        public java.util.Set<UUID> findIdsByStatus(int tenantId, String status) {
            return byId.values().stream().filter(a -> a.tenantId() == tenantId && a.status().name().equals(status))
                    .map(UserAccount::id).collect(java.util.stream.Collectors.toSet());
        }

        @Override
        public Map<UUID, com.vsp.identity.account.domain.AccountStatus> findStatuses(int tenantId,
                                                                                       java.util.Collection<UUID> ids) {
            Map<UUID, com.vsp.identity.account.domain.AccountStatus> result = new HashMap<>();
            ids.forEach(id -> {
                UserAccount a = byId.get(id);
                if (a != null && a.tenantId() == tenantId) {
                    result.put(id, a.status());
                }
            });
            return result;
        }

        @Override
        public Runnable snapshot() {
            // Sao chép sâu: UserAccount đổi tại chỗ (anonymize), chụp tham chiếu thì rollback không khôi phục được.
            Map<UUID, UserAccount> copy = new HashMap<>();
            byId.forEach((id, a) -> copy.put(id, UserAccount.reconstitute(a.id(), a.tenantId(), a.status(),
                    a.disabledReason(), a.disabledNote(), a.lastLoginAt(), a.createdAt(), a.deletedAt(), a.version(),
                    a.identifiers().stream().map(i -> new UserIdentifier(i.id(), i.type(), i.valueHash(),
                            i.valueEnc(), i.encKeyVersion(), i.isPrimary(), i.verifiedAt(), i.deletedAt())).toList())));
            return () -> {
                byId.clear();
                byId.putAll(copy);
            };
        }

        @Override
        public UserAccount save(UserAccount account) {
            byId.put(account.id(), account);
            return account;
        }

        @Override
        public Optional<UserAccount> findById(UUID id) {
            return Optional.ofNullable(byId.get(id));
        }

        @Override
        public Optional<UserAccount> findByIdentifier(int tenantId, IdentifierType type, byte[] valueHash) {
            return byId.values().stream()
                    .filter(a -> a.tenantId() == tenantId)
                    .filter(a -> a.identifiers().stream().anyMatch(i -> i.type() == type
                            && java.util.Arrays.equals(i.valueHash(), valueHash)))
                    .findFirst();
        }

        @Override
        public List<UUID> findInactiveIds(int tenantId, Instant cutoff, int limit) {
            return byId.values().stream()
                    .filter(a -> a.tenantId() == tenantId
                            && a.status() == com.vsp.identity.account.domain.AccountStatus.ACTIVE
                            && a.inactiveSince(cutoff))
                    .map(UserAccount::id).sorted().limit(limit).toList();
        }
    }

    /** Các version {@code tenant_policy} theo tenant id, YAML đọc bằng parser thật; không có bản ACTIVE thì mặc định. */
    public static final class MemoryTenantPolicyRepository implements TenantPolicyRepository, Rollbackable {
        private final Map<Integer, List<StoredPolicy>> byTenant = new HashMap<>();
        private final YamlPolicyParser parser = new YamlPolicyParser();

        /** Đặt {@code yaml} thành version ACTIVE mới (như admin chạy SQL), không kiểm hợp lệ, không qua duyệt. */
        public void put(int tenantId, String yaml) {
            int version = maxVersion(tenantId) + 1;
            List<StoredPolicy> list = byTenant.computeIfAbsent(tenantId, k -> new ArrayList<>());
            list.replaceAll(p -> StoredPolicy.ACTIVE.equals(p.status())
                    ? withStatus(p, StoredPolicy.ARCHIVED, p.decidedBy(), p.decidedAt()) : p);
            list.add(new StoredPolicy(version, StoredPolicy.ACTIVE, yaml, null, null, java.time.Instant.EPOCH, null,
                    null));
        }

        @Override
        public Optional<TenantPolicy> findActive(int tenantId, TenantPolicy base) {
            return findActiveDocument(tenantId).map(p -> parser.parse(p.yaml(), p.version(), base));
        }

        @Override
        public Optional<StoredPolicy> findActiveDocument(int tenantId) {
            return withStatus(tenantId, StoredPolicy.ACTIVE);
        }

        @Override
        public Optional<StoredPolicy> lockActive(int tenantId) {
            return findActiveDocument(tenantId);
        }

        @Override
        public Optional<StoredPolicy> findVersion(int tenantId, int version) {
            return versions(tenantId).stream().filter(p -> p.version() == version).findFirst();
        }

        @Override
        public Optional<StoredPolicy> lockVersion(int tenantId, int version) {
            return findVersion(tenantId, version);
        }

        @Override
        public Optional<StoredPolicy> findDraft(int tenantId) {
            return withStatus(tenantId, StoredPolicy.DRAFT);
        }

        @Override
        public List<StoredPolicy> history(int tenantId) {
            return versions(tenantId).stream()
                    .sorted(java.util.Comparator.comparingInt(StoredPolicy::version).reversed())
                    .map(p -> new StoredPolicy(p.version(), p.status(), null, p.baseVersion(), p.createdBy(),
                            p.createdAt(), p.decidedBy(), p.decidedAt()))
                    .toList();
        }

        @Override
        public int maxVersion(int tenantId) {
            return versions(tenantId).stream().mapToInt(StoredPolicy::version).max().orElse(0);
        }

        @Override
        public void insertDraft(int tenantId, StoredPolicy draft) {
            if (findVersion(tenantId, draft.version()).isPresent() || findDraft(tenantId).isPresent()) {
                throw new DomainException(IdentityError.VERSION_CONFLICT);
            }
            byTenant.computeIfAbsent(tenantId, k -> new ArrayList<>()).add(draft);
        }

        @Override
        public void activateDraft(int tenantId, int version, UUID approvedBy, java.time.Instant at) {
            versions(tenantId).replaceAll(p -> StoredPolicy.ACTIVE.equals(p.status())
                    ? withStatus(p, StoredPolicy.ARCHIVED, p.decidedBy(), p.decidedAt()) : p);
            decide(tenantId, version, StoredPolicy.ACTIVE, approvedBy, at);
        }

        @Override
        public void rejectDraft(int tenantId, int version, UUID rejectedBy, java.time.Instant at) {
            decide(tenantId, version, StoredPolicy.REJECTED, rejectedBy, at);
        }

        @Override
        public Runnable snapshot() {
            Map<Integer, List<StoredPolicy>> copy = new HashMap<>();
            byTenant.forEach((k, v) -> copy.put(k, new ArrayList<>(v)));
            return () -> {
                byTenant.clear();
                byTenant.putAll(copy);
            };
        }

        private void decide(int tenantId, int version, String status, UUID by, java.time.Instant at) {
            if (findVersion(tenantId, version).filter(p -> StoredPolicy.DRAFT.equals(p.status())).isEmpty()) {
                throw new DomainException(IdentityError.VERSION_CONFLICT);
            }
            versions(tenantId).replaceAll(p -> p.version() == version ? withStatus(p, status, by, at) : p);
        }

        private static StoredPolicy withStatus(StoredPolicy p, String status, UUID by, java.time.Instant at) {
            return new StoredPolicy(p.version(), status, p.yaml(), p.baseVersion(), p.createdBy(), p.createdAt(), by,
                    at);
        }

        private Optional<StoredPolicy> withStatus(int tenantId, String status) {
            return versions(tenantId).stream().filter(p -> status.equals(p.status())).findFirst();
        }

        private List<StoredPolicy> versions(int tenantId) {
            return byTenant.getOrDefault(tenantId, new ArrayList<>());
        }
    }

    public static final class MemoryTenantRepository implements TenantRepository {
        private final Tenant customer = new Tenant(1, "CUSTOMER", RealmType.CUSTOMER, "https://id.test/customer", true);
        private final Tenant staff = new Tenant(2, "STAFF", RealmType.STAFF, "https://id.test/staff", true);

        @Override
        public Optional<Tenant> findByCode(String code) {
            return java.util.stream.Stream.of(customer, staff).filter(t -> t.code().equals(code)).findFirst();
        }

        @Override
        public Optional<Tenant> findById(int id) {
            return java.util.stream.Stream.of(customer, staff).filter(t -> t.id() == id).findFirst();
        }

        @Override
        public List<Tenant> findAllActive() {
            return List.of(customer, staff);
        }
    }

    public static final class MemorySessionRepository implements SessionRepository, Rollbackable {
        private final Map<UUID, AuthSession> byId = new HashMap<>();

        public int size() {
            return byId.size();
        }

        @Override
        public Runnable snapshot() {
            // Sao chép sâu: AuthSession đổi tại chỗ (revoke), chụp tham chiếu thì rollback không khôi phục được.
            Map<UUID, AuthSession> copy = new HashMap<>();
            byId.forEach((id, s) -> copy.put(id, new AuthSession(s.id(), s.tenantId(), s.userId(), s.channel(),
                    s.deviceRef(), s.authMethods(), s.authLevel(), s.createdAt(), s.expiresAt(), s.revokedAt(),
                    s.revokeReason(), s.lastActiveAt(), s.authenticatedAt(), s.scope(), s.userDeviceId())));
            return () -> {
                byId.clear();
                byId.putAll(copy);
            };
        }

        @Override
        public AuthSession save(AuthSession session) {
            byId.put(session.id(), session);
            return session;
        }

        @Override
        public Optional<AuthSession> findById(UUID id) {
            return Optional.ofNullable(byId.get(id));
        }

        @Override
        public List<AuthSession> findActiveByUser(UUID userId) {
            return byId.values().stream().filter(s -> s.userId().equals(userId) && s.revokedAt() == null).toList();
        }

        @Override
        public List<AuthSession> findActiveByDevice(UUID userId, UUID userDeviceId, Instant now) {
            return byId.values().stream().filter(s -> s.userId().equals(userId) && userDeviceId.equals(s.userDeviceId())
                    && s.isActive(now)).toList();
        }

        @Override
        public void detachDevices(UUID userId) {
            byId.replaceAll((id, s) -> !s.userId().equals(userId) || s.userDeviceId() == null ? s
                    : new AuthSession(s.id(), s.tenantId(), s.userId(), s.channel(), s.deviceRef(), s.authMethods(),
                            s.authLevel(), s.createdAt(), s.expiresAt(), s.revokedAt(), s.revokeReason(),
                            s.lastActiveAt(), s.authenticatedAt(), s.scope(), null));
        }

        @Override
        public void touch(UUID sessionId, Instant at) {
            AuthSession session = byId.get(sessionId);
            if (session != null && session.revokedAt() == null) {
                session.touch(at);
            }
        }

        @Override
        public boolean reauthenticate(UUID sessionId, Instant at) {
            AuthSession session = byId.get(sessionId);
            if (session == null || !session.isActive(at)) {
                return false;
            }
            session.reauthenticate(at);
            return true;
        }

        @Override
        public int deleteExpiredBefore(Instant cutoff, int limit) {
            List<UUID> ids = byId.values().stream().filter(s -> s.expiresAt().isBefore(cutoff)).map(AuthSession::id)
                    .sorted().limit(limit).toList();
            ids.forEach(byId::remove);
            return ids.size();
        }

        /** {@link AuthSession} không giữ IP/user agent: không có gì để ẩn danh. */
        @Override
        public int anonymizeCreatedBefore(Instant cutoff, int limit) {
            return 0;
        }
    }

    public static final class MemoryDenylist implements SessionDenylistPort {
        public final java.util.Set<UUID> denied = new java.util.HashSet<>();
        public final Map<UUID, java.time.Instant> users = new HashMap<>();

        @Override
        public void denySession(UUID sessionId, Duration ttl) {
            denied.add(sessionId);
        }

        @Override
        public boolean isSessionDenied(UUID sessionId) {
            return denied.contains(sessionId);
        }

        @Override
        public void denyUser(UUID userId, java.time.Instant notBefore, Duration ttl) {
            // Redis chỉ lưu epoch giây: fake cũng làm tròn để bắt lỗi cùng giây.
            users.merge(userId, notBefore.truncatedTo(java.time.temporal.ChronoUnit.SECONDS),
                    (a, b) -> a.isAfter(b) ? a : b);
        }

        @Override
        public Optional<java.time.Instant> userDeniedSince(UUID userId) {
            return Optional.ofNullable(users.get(userId));
        }
    }

    public static final class FakeIssuer implements AccessTokenIssuerPort {
        public AccessClaims last;

        @Override
        public String issue(String tenantCode, AccessClaims claims) {
            last = claims;
            return "jwt." + claims.jwtId();
        }
    }

    /** Mô phỏng ngữ nghĩa của script Lua xoay refresh token. */
    public static final class MemoryRefreshStore implements RefreshTokenStorePort {
        private final Clock clock;
        private final Map<String, RefreshData> active = new HashMap<>();
        private final Map<String, Object[]> used = new HashMap<>();

        public MemoryRefreshStore(Clock clock) {
            this.clock = clock;
        }

        @Override
        public void create(String tokenHash, RefreshData data, Duration ttl) {
            active.put(tokenHash, data);
        }

        @Override
        public RefreshRotation rotate(String presentedHash, String newHash, Duration ttl, Duration grace) {
            RefreshData data = active.remove(presentedHash);
            if (data != null) {
                used.put(presentedHash, new Object[] {data, clock.instant()});
                active.put(newHash, data);
                return new RefreshRotation(RefreshRotation.Outcome.OK, Optional.of(data));
            }
            Object[] old = used.get(presentedHash);
            if (old == null) {
                return new RefreshRotation(RefreshRotation.Outcome.UNKNOWN, Optional.empty());
            }
            RefreshData oldData = (RefreshData) old[0];
            boolean inGrace = Duration.between((Instant) old[1], clock.instant()).compareTo(grace) <= 0;
            if (inGrace) {
                active.put(newHash, oldData);
                return new RefreshRotation(RefreshRotation.Outcome.GRACE, Optional.of(oldData));
            }
            return new RefreshRotation(RefreshRotation.Outcome.REUSED, Optional.of(oldData));
        }

        @Override
        public Optional<RefreshData> find(String tokenHash) {
            return Optional.ofNullable(active.get(tokenHash));
        }

        @Override
        public void delete(String tokenHash) {
            active.remove(tokenHash);
        }
    }

    public static final class MemoryCredentialRepository implements CredentialRepository, Rollbackable {
        private final Map<UUID, PasswordCredential> byUser = new HashMap<>();

        @Override
        public Optional<PasswordCredential> findPassword(UUID userId) {
            return Optional.ofNullable(byUser.get(userId));
        }

        @Override
        public void savePassword(PasswordCredential credential) {
            byUser.put(credential.userId(), credential);
        }

        @Override
        public void deletePassword(UUID userId) {
            byUser.remove(userId);
        }

        @Override
        public Runnable snapshot() {
            Map<UUID, PasswordCredential> copy = new HashMap<>(byUser);
            return () -> {
                byUser.clear();
                byUser.putAll(copy);
            };
        }
    }

    /** Băm giả, không tốn CPU: "h{version}:" + mật khẩu. */
    public static final class FakeHasher implements PasswordHasherPort {
        public int version = 1;
        public int hashCalls;

        @Override
        public int currentParamsVersion() {
            return version;
        }

        @Override
        public String hash(String rawPassword) {
            hashCalls++;
            return "h" + version + ":" + rawPassword;
        }

        @Override
        public boolean matches(String rawPassword, String encoded) {
            return encoded.substring(encoded.indexOf(':') + 1).equals(rawPassword);
        }
    }

    public static final class MemoryThrottle implements LoginThrottlePort {
        private final Map<UUID, Integer> failures = new HashMap<>();
        private final Map<UUID, Duration> locks = new HashMap<>();

        @Override
        public Optional<Duration> lockRemaining(UUID userId) {
            return Optional.ofNullable(locks.get(userId));
        }

        @Override
        public int recordFailure(UUID userId, Duration window) {
            return failures.merge(userId, 1, Integer::sum);
        }

        @Override
        public void lock(UUID userId, Duration duration) {
            locks.put(userId, duration);
        }

        @Override
        public void reset(UUID userId) {
            failures.remove(userId);
        }

        @Override
        public void unlock(UUID userId) {
            failures.remove(userId);
            locks.remove(userId);
        }

        public boolean isLocked(UUID userId) {
            return locks.containsKey(userId);
        }
    }

    public static final class MemoryMfaChallenges implements MfaChallengeStorePort {
        private final Map<String, PendingMfa> byToken = new HashMap<>();

        @Override
        public void put(String mfaToken, PendingMfa pending, Duration ttl) {
            byToken.put(mfaToken, pending);
        }

        @Override
        public Optional<PendingMfa> get(String mfaToken) {
            return Optional.ofNullable(byToken.get(mfaToken));
        }

        @Override
        public void delete(String mfaToken) {
            byToken.remove(mfaToken);
        }

        /** Mô phỏng hết hạn 5 phút. */
        public void expireAll() {
            byToken.clear();
        }
    }

    public static final class MemoryDeviceTrust implements DeviceTrustPort {
        private final Map<UUID, Set<String>> tokens = new HashMap<>();
        private int seq;

        @Override
        public String issue(UUID userId, Duration ttl) {
            String token = "trust-" + (++seq);
            tokens.computeIfAbsent(userId, k -> new java.util.HashSet<>()).add(token);
            return token;
        }

        @Override
        public boolean isTrusted(UUID userId, String token) {
            return token != null && tokens.getOrDefault(userId, Set.of()).contains(token);
        }

        @Override
        public void revokeAll(UUID userId) {
            tokens.remove(userId);
        }
    }

    /** Thiết bị và khoá trong bộ nhớ; giữ thứ tự thêm vào. */
    public static final class MemoryDeviceRepository implements DeviceRepository, Rollbackable {
        private final Map<UUID, UserDevice> devices = new java.util.LinkedHashMap<>();
        private final Map<UUID, DeviceKey> keys = new java.util.LinkedHashMap<>();
        private boolean failDelete;
        private Runnable beforeTouch;

        private Map<UUID, UserDevice> snapshotDevices;
        private Map<UUID, DeviceKey> snapshotKeys;

        /**
         * Chạy {@code hook} một lần ngay trước lần ghi "đã dùng" kế tiếp, để mô phỏng gỡ thiết bị chen giữa đọc và
         * ghi. Hook đóng vai một transaction khác đã commit: thay đổi của nó lên kho thiết bị được giữ lại cả khi
         * transaction đang chạy rollback.
         */
        public void beforeTouch(Runnable hook) {
            this.beforeTouch = hook;
        }

        private void fireBeforeTouch() {
            Runnable hook = beforeTouch;
            beforeTouch = null;
            if (hook != null) {
                hook.run();
                if (snapshotDevices != null) {
                    snapshotDevices.clear();
                    snapshotDevices.putAll(devices);
                    snapshotKeys.clear();
                    snapshotKeys.putAll(keys);
                }
            }
        }

        public List<UserDevice> devicesOf(UUID userId) {
            return devices.values().stream().filter(d -> d.userId().equals(userId)).toList();
        }

        public List<DeviceKey> keysOf(UUID userId) {
            return keys.values().stream().filter(k -> k.userId().equals(userId)).toList();
        }

        @Override
        public Optional<UserDevice> findDevice(UUID deviceId) {
            return Optional.ofNullable(devices.get(deviceId));
        }

        @Override
        public Optional<UserDevice> findDeviceByHash(UUID userId, byte[] deviceHash) {
            return devices.values().stream()
                    .filter(d -> d.userId().equals(userId) && java.util.Arrays.equals(d.deviceHash(), deviceHash))
                    .findFirst();
        }

        @Override
        public List<UserDevice> findActiveDevices(UUID userId) {
            return devicesOf(userId).stream().filter(UserDevice::isActive).toList();
        }

        @Override
        public void saveDevice(UserDevice device) {
            devices.put(device.id(), device);
        }

        @Override
        public List<DeviceKey> findActiveKeys(UUID userId) {
            return keysOf(userId).stream().filter(DeviceKey::isActive).toList();
        }

        @Override
        public Optional<DeviceKey> findKeyByCredentialId(String credentialId) {
            return keys.values().stream().filter(k -> k.credentialId().equals(credentialId)).findFirst();
        }

        @Override
        public void saveKey(DeviceKey key) {
            keys.put(key.id(), key);
        }

        @Override
        public boolean touchKey(UUID keyId, Instant at) {
            fireBeforeTouch();
            DeviceKey key = keys.get(keyId);
            if (key == null || !key.isActive()) {
                return false;
            }
            Instant last = key.lastUsedAt();
            keys.put(keyId, key.used(last != null && last.isAfter(at) ? last : at));
            return true;
        }

        @Override
        public boolean touchDevice(UUID deviceId, Instant at) {
            UserDevice device = devices.get(deviceId);
            if (device == null || !device.isActive()) {
                return false;
            }
            devices.put(deviceId, device.touched(device.lastSeenAt().isAfter(at) ? device.lastSeenAt() : at));
            return true;
        }

        /** Lần xoá kế tiếp ném lỗi, để thử rollback. */
        public void failOnDelete() {
            this.failDelete = true;
        }

        @Override
        public void deleteAll(UUID userId) {
            if (failDelete) {
                failDelete = false;
                throw new IllegalStateException("lỗi giả lập khi xoá thiết bị");
            }
            keys.values().removeIf(k -> k.userId().equals(userId));
            devices.values().removeIf(d -> d.userId().equals(userId));
        }

        @Override
        public Runnable snapshot() {
            Map<UUID, UserDevice> deviceCopy = new java.util.LinkedHashMap<>(devices);
            Map<UUID, DeviceKey> keyCopy = new java.util.LinkedHashMap<>(keys);
            snapshotDevices = deviceCopy;
            snapshotKeys = keyCopy;
            return () -> {
                devices.clear();
                devices.putAll(deviceCopy);
                keys.clear();
                keys.putAll(keyCopy);
            };
        }
    }

    /** Challenge khoá thiết bị dùng một lần, hết hạn theo {@code clock} như TTL của Redis. */
    public static final class MemoryDeviceChallenges implements DeviceChallengeStorePort {
        private final Clock clock;
        private final Map<String, Object[]> byId = new HashMap<>();

        public MemoryDeviceChallenges(Clock clock) {
            this.clock = clock;
        }

        @Override
        public void put(String challengeId, DeviceChallenge challenge, Duration ttl) {
            byId.put(challengeId, new Object[] {challenge, clock.instant().plus(ttl)});
        }

        @Override
        public Optional<DeviceChallenge> take(String challengeId) {
            Object[] entry = byId.remove(challengeId);
            if (entry == null || !clock.instant().isBefore((Instant) entry[1])) {
                return Optional.empty();
            }
            return Optional.of((DeviceChallenge) entry[0]);
        }
    }

    /** Liên kết IdP theo người dùng; chỉ đủ cho test xoá dữ liệu. */
    public static final class MemoryFederation implements FederationApi, Rollbackable {
        public final Map<UUID, List<String>> linksByUser = new HashMap<>();
        /** Cấu hình OIDC của đối tác theo mã kênh. */
        public final Map<String, IdpConfigView> partnerIdps = new HashMap<>();
        /** Cấu hình IdP trả cho mọi realm và provider; null là chưa cấu hình. */
        public IdpConfigView idp;

        @Override
        public Optional<IdpConfigView> idpConfig(String tenantCode, String providerCode) {
            return Optional.ofNullable(idp);
        }

        @Override
        public Optional<UUID> findUser(String tenantCode, String providerCode, String issuer, String subject) {
            return linksByUser.entrySet().stream().filter(e -> e.getValue().contains(issuer + "|" + subject))
                    .map(Map.Entry::getKey).findFirst();
        }

        @Override
        public void link(String tenantCode, UUID userId, String providerCode, String issuer, String subject) {
            linksByUser.computeIfAbsent(userId, k -> new ArrayList<>()).add(issuer + "|" + subject);
        }

        @Override
        public void recordLogin(String tenantCode, String providerCode, String issuer, String subject) {
        }

        @Override
        public void unlinkAll(UUID userId) {
            linksByUser.remove(userId);
        }

        @Override
        public boolean isLinked(UUID userId, String providerCode) {
            return linksByUser.containsKey(userId);
        }

        /** Bản giả không lưu provider: mọi liên kết coi là {@code GOOGLE}. */
        @Override
        public List<String> providersOf(UUID userId) {
            return linksByUser.containsKey(userId) ? List.of("GOOGLE") : List.of();
        }

        @Override
        public Optional<IdpConfigView> partnerIdpConfig(String tenantCode, String channelCode) {
            return Optional.ofNullable(partnerIdps.get(channelCode));
        }

        /** Không phân biệt realm và provider: trả mọi liên kết. */
        @Override
        public List<com.vsp.identity.federation.api.FederatedLinkView> listLinks(String tenantCode,
                                                                                       String providerCode) {
            List<com.vsp.identity.federation.api.FederatedLinkView> result = new ArrayList<>();
            linksByUser.forEach((userId, keys) -> keys.forEach(k -> result.add(
                    new com.vsp.identity.federation.api.FederatedLinkView(userId,
                            k.substring(0, k.indexOf('|')), k.substring(k.indexOf('|') + 1)))));
            return result;
        }

        @Override
        public Runnable snapshot() {
            Map<UUID, List<String>> copy = new HashMap<>(linksByUser);
            return () -> {
                linksByUser.clear();
                linksByUser.putAll(copy);
            };
        }
    }

    /** Claim nhân viên cố định theo người dùng; mặc định không có vai trò. */
    public static final class StaticStaffClaims implements StaffClaimsPort {
        public final Map<UUID, StaffClaims> byUser = new HashMap<>();
        public int calls;

        @Override
        public StaffClaims claimsFor(UUID userId) {
            calls++;
            return byUser.getOrDefault(userId, new StaffClaims(List.of(), List.of(), Map.of()));
        }
    }

    /** Hồ sơ nhân viên trong bộ nhớ, ghi vào danh sách do test giữ; mã nhân viên duy nhất như chỉ mục thật. */
    public static final class MemoryStaffProfiles implements StaffProfileRepository {
        private final List<StaffProfile> rows;

        public MemoryStaffProfiles(List<StaffProfile> rows) {
            this.rows = rows;
        }

        @Override
        public void upsert(StaffProfile profile) {
            if (profile.employeeCode() != null && rows.stream().anyMatch(r -> !r.userId().equals(profile.userId())
                    && profile.employeeCode().equals(r.employeeCode()))) {
                throw new com.vsp.identity.shared.kernel.DomainException(
                        com.vsp.identity.shared.kernel.IdentityError.IDENTIFIER_EXISTS);
            }
            rows.removeIf(r -> r.userId().equals(profile.userId()));
            rows.add(profile);
        }

        @Override
        public Optional<UUID> findUserIdByEmployeeCode(String employeeCode) {
            return rows.stream().filter(r -> employeeCode.equals(r.employeeCode())).map(StaffProfile::userId)
                    .findFirst();
        }

        @Override
        public Optional<StaffProfile> findByUserId(UUID userId) {
            return rows.stream().filter(r -> r.userId().equals(userId)).findFirst();
        }

        @Override
        public List<StaffProfile> search(String text, String code, java.util.Set<UUID> include,
                                         java.util.Set<UUID> exclude, int offset, int limit) {
            return matching(text, code).filter(r -> include == null || include.contains(r.userId()))
                    .filter(r -> exclude == null || !exclude.contains(r.userId())).skip(offset).limit(limit).toList();
        }

        @Override
        public long count(String text, String code, java.util.Set<UUID> include, java.util.Set<UUID> exclude) {
            return matching(text, code).filter(r -> include == null || include.contains(r.userId()))
                    .filter(r -> exclude == null || !exclude.contains(r.userId())).count();
        }

        private java.util.stream.Stream<StaffProfile> matching(String text, String code) {
            return rows.stream()
                    .filter(r -> (text == null && code == null)
                            || (text != null && r.displayNameSearch().contains(text))
                            || (code != null && code.equals(r.employeeCode())))
                    .sorted(java.util.Comparator.comparing(StaffProfile::displayNameSearch)
                            .thenComparing(StaffProfile::userId));
        }
    }

    /** Vai trò theo tenant; mặc định trống, test thêm bằng {@link #add}. */
    public static final class MemoryRoleRepository implements RoleRepository {
        private final Map<Integer, Role> byId = new HashMap<>();

        public MemoryRoleRepository add(Role role) {
            byId.put(role.id(), role);
            return this;
        }

        public List<Role> all() {
            return List.copyOf(byId.values());
        }

        @Override
        public Optional<Role> findByCode(int tenantId, String roleCode) {
            return byId.values().stream().filter(r -> r.tenantId() == tenantId && r.code().equals(roleCode))
                    .findFirst();
        }

        @Override
        public Optional<Role> findById(int roleId) {
            return Optional.ofNullable(byId.get(roleId));
        }

        @Override
        public List<Role> findAllByTenant(int tenantId) {
            return byId.values().stream().filter(r -> r.tenantId() == tenantId).toList();
        }
    }

    /** Application như seed migration (identity, ticket, notification, file), đổi trạng thái bằng {@link #put}. */
    public static final class MemoryApplicationRepository implements ApplicationRepository {
        private final Map<String, Application> byCode = new java.util.LinkedHashMap<>();

        public MemoryApplicationRepository() {
            put(new Application(1, "identity", "Identity Service", true));
            put(new Application(2, "ticket", "Ticket Platform", true));
            put(new Application(3, "notification", "Notification Hub", true));
            put(new Application(4, "file", "File Storage", true));
        }

        public void put(Application application) {
            byCode.put(application.code(), application);
        }

        @Override
        public Optional<Application> findByCode(String code) {
            return Optional.ofNullable(byCode.get(code));
        }

        @Override
        public List<Application> findAll() {
            return List.copyOf(byCode.values());
        }
    }

    /** Gán vai trò và yêu cầu gán; {@code findActiveByUser} chỉ trả dòng ACTIVE như câu SQL thật. */
    public static final class MemoryRbacRepository implements RbacRepository {
        public final List<UserRole> userRoles = new ArrayList<>();
        public final Map<UUID, RoleAssignmentRequest> requests = new java.util.LinkedHashMap<>();
        private final MemoryRoleRepository roles;

        public MemoryRbacRepository(MemoryRoleRepository roles) {
            this.roles = roles;
        }

        @Override
        public UserRole save(UserRole userRole) {
            userRoles.removeIf(r -> r.userId().equals(userRole.userId()) && r.roleId() == userRole.roleId());
            userRoles.add(userRole);
            return userRole;
        }

        @Override
        public Optional<UserRole> find(UUID userId, int roleId) {
            return userRoles.stream().filter(r -> r.userId().equals(userId) && r.roleId() == roleId).findFirst();
        }

        @Override
        public List<UserRole> findActiveByUser(UUID userId) {
            return userRoles.stream().filter(r -> r.userId().equals(userId) && r.status() == AssignmentStatus.ACTIVE)
                    .toList();
        }

        @Override
        public List<UserRole> findByUserAndStatus(UUID userId, AssignmentStatus status) {
            return userRoles.stream().filter(r -> r.userId().equals(userId) && r.status() == status).toList();
        }

        @Override
        public List<UserRole> findByStatusBefore(AssignmentStatus status, Instant cutoff) {
            return userRoles.stream().filter(r -> r.status() == status && r.grantedAt().isBefore(cutoff)).toList();
        }

        @Override
        public RoleAssignmentRequest save(RoleAssignmentRequest request) {
            requests.put(request.id(), request);
            return request;
        }

        @Override
        public Optional<RoleAssignmentRequest> findRequest(UUID requestId) {
            return Optional.ofNullable(requests.get(requestId));
        }

        @Override
        public List<RoleAssignmentRequest> findPendingRequests(int tenantId) {
            return requests.values().stream().filter(q -> q.status() == RoleAssignmentRequest.Status.PENDING)
                    .filter(q -> roles.findById(q.roleId()).map(r -> r.tenantId() == tenantId).orElse(false))
                    .toList();
        }

        @Override
        public int expirePendingRequests(Instant cutoff, Instant now) {
            List<RoleAssignmentRequest> expired = requests.values().stream()
                    .filter(q -> q.status() == RoleAssignmentRequest.Status.PENDING && q.createdAt().isBefore(cutoff))
                    .toList();
            expired.forEach(q -> q.expire(now));
            return expired.size();
        }

        @Override
        public List<UserRole> findRecertificationDue(int tenantId, Instant cutoff, int limit) {
            return userRoles.stream()
                    .filter(r -> r.status() == AssignmentStatus.ACTIVE && r.reviewedAt().isBefore(cutoff))
                    .filter(r -> roles.findById(r.roleId()).map(x -> x.sensitive() && x.tenantId() == tenantId)
                            .orElse(false))
                    .sorted(java.util.Comparator.comparing(UserRole::reviewedAt)).limit(limit).toList();
        }

        @Override
        public java.util.Set<UUID> findActiveUserIds(java.util.Set<Integer> roleIds) {
            return userRoles.stream().filter(r -> r.status() == AssignmentStatus.ACTIVE && roleIds.contains(r.roleId()))
                    .map(UserRole::userId).collect(java.util.stream.Collectors.toSet());
        }

        @Override
        public List<UserRole> findNotRevokedByUser(UUID userId) {
            return userRoles.stream().filter(r -> r.userId().equals(userId) && r.status() != AssignmentStatus.REVOKED)
                    .toList();
        }

        @Override
        public List<RoleAssignmentRequest> findRequests(int tenantId, RoleAssignmentRequest.Status status, UUID userId,
                                                        int limit) {
            var comparator = status == RoleAssignmentRequest.Status.PENDING
                    ? java.util.Comparator.comparing(RoleAssignmentRequest::createdAt)
                    : java.util.Comparator.comparing(RoleAssignmentRequest::decidedAt).reversed();
            var stream = requests.values().stream().filter(q -> q.status() == status)
                    .filter(q -> userId == null || q.userId().equals(userId))
                    .filter(q -> roles.findById(q.roleId()).map(r -> r.tenantId() == tenantId).orElse(false))
                    .sorted(comparator);
            return (limit > 0 ? stream.limit(limit) : stream).toList();
        }
    }

    /** Ghi vai trò trên {@link MemoryRoleRepository} (Role bất biến nên thay bản mới), đếm người giữ trên {@link MemoryRbacRepository}. */
    public static final class MemoryRoleCatalog implements com.vsp.identity.rbac.domain.RoleCatalogRepository {
        private final MemoryRoleRepository roles;
        private final MemoryRbacRepository assignments;

        public MemoryRoleCatalog(MemoryRoleRepository roles, MemoryRbacRepository assignments) {
            this.roles = roles;
            this.assignments = assignments;
        }

        @Override
        public Role insert(int tenantId, String code, String nameVi, String application, boolean sensitive,
                           List<String> keys, UUID by) {
            int id = roles.all().stream().mapToInt(Role::id).max().orElse(0) + 1;
            Role role = new Role(id, tenantId, code, sensitive, List.copyOf(keys), Set.of(), application, nameVi,
                    Role.ACTIVE, 0, Instant.EPOCH);
            roles.add(role);
            return role;
        }

        @Override
        public Optional<Role> lockByCode(int tenantId, String code) {
            return roles.findByCode(tenantId, code);
        }

        @Override
        public void update(int roleId, String nameVi, boolean sensitive, List<String> keys, UUID by) {
            Role r = roles.findById(roleId).orElseThrow();
            roles.add(new Role(r.id(), r.tenantId(), r.code(), sensitive, List.copyOf(keys), r.permissions(),
                    r.application(), nameVi, r.status(), r.version() + 1, Instant.EPOCH));
        }

        @Override
        public void replacePermissions(int roleId, Set<String> codes) {
            Role r = roles.findById(roleId).orElseThrow();
            roles.add(new Role(r.id(), r.tenantId(), r.code(), r.sensitive(), r.requiredScopeKeys(), Set.copyOf(codes),
                    r.application(), r.nameVi(), r.status(), r.version(), r.updatedAt()));
        }

        @Override
        public void archive(int roleId, UUID by) {
            Role r = roles.findById(roleId).orElseThrow();
            roles.add(new Role(r.id(), r.tenantId(), r.code(), r.sensitive(), r.requiredScopeKeys(), r.permissions(),
                    r.application(), r.nameVi(), Role.ARCHIVED, r.version() + 1, Instant.EPOCH));
        }

        @Override
        public Map<Integer, Integer> holderCounts(int tenantId) {
            Map<Integer, Integer> counts = new HashMap<>();
            assignments.userRoles.stream().filter(u -> u.status() != AssignmentStatus.REVOKED)
                    .forEach(u -> counts.merge(u.roleId(), 1, Integer::sum));
            return counts;
        }

        @Override
        public boolean hasPendingRequest(int roleId) {
            return assignments.requests.values().stream()
                    .anyMatch(q -> q.roleId() == roleId && q.status() == RoleAssignmentRequest.Status.PENDING);
        }
    }

    /** Danh mục mã quyền trong bộ nhớ; mã của vai trò không có ở đây thì mô tả là null. */
    public static final class MemoryPermissionRepository implements com.vsp.identity.rbac.domain.PermissionRepository {
        public final Map<String, com.vsp.identity.rbac.domain.Permission> byCode = new java.util.TreeMap<>();
        private final MemoryRoleRepository roles;

        public MemoryPermissionRepository(MemoryRoleRepository roles) {
            this.roles = roles;
        }

        @Override
        public com.vsp.identity.rbac.domain.Permission insert(String code, int applicationId, String descriptionVi) {
            int id = byCode.values().stream().mapToInt(com.vsp.identity.rbac.domain.Permission::id).max().orElse(0) + 1;
            var permission = new com.vsp.identity.rbac.domain.Permission(id, code, code.split("\\.")[0],
                    descriptionVi, Instant.EPOCH);
            byCode.put(code, permission);
            return permission;
        }

        @Override
        public void updateDescription(String code, String descriptionVi) {
            var p = byCode.get(code);
            byCode.put(code, new com.vsp.identity.rbac.domain.Permission(p.id(), code, p.application(),
                    descriptionVi, Instant.EPOCH));
        }

        @Override
        public void delete(String code) {
            byCode.remove(code);
        }

        @Override
        public Map<String, Integer> activeRoleCounts() {
            Map<String, Integer> counts = new HashMap<>();
            roles.all().stream().filter(r -> !r.archived())
                    .forEach(r -> r.permissions().forEach(code -> counts.merge(code, 1, Integer::sum)));
            return counts;
        }

        @Override
        public boolean inAnyRole(String code) {
            return roles.all().stream().anyMatch(r -> r.permissions().contains(code));
        }

        public MemoryPermissionRepository put(com.vsp.identity.rbac.domain.Permission permission) {
            byCode.put(permission.code(), permission);
            return this;
        }

        @Override
        public List<com.vsp.identity.rbac.domain.Permission> findAll() {
            return List.copyOf(byCode.values());
        }

        @Override
        public Optional<com.vsp.identity.rbac.domain.Permission> findByCode(String code) {
            return Optional.ofNullable(byCode.get(code));
        }
    }
}
