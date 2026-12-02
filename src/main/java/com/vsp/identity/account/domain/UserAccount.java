package com.vsp.identity.account.domain;

import java.time.Duration;
import java.time.Instant;
import java.util.ArrayList;
import java.util.Collections;
import java.util.List;
import java.util.Objects;
import java.util.UUID;
import com.vsp.identity.shared.kernel.DomainException;
import com.vsp.identity.shared.kernel.IdentityError;

/**
 * Aggregate tài khoản đăng nhập. Chỉ chứa trạng thái và định danh, không chứa hồ sơ cá nhân
 * (họ tên, ngày sinh, CCCD, consent, KYC thuộc customer-service, xem CLAUDE.md mục 2).
 */
public final class UserAccount {

    /** Chỉ ghi last_login_at khi cũ hơn mức này, tránh khuếch đại ghi (schema comment). */
    static final Duration LAST_LOGIN_RESOLUTION = Duration.ofHours(1);

    private final UUID id;
    private final int tenantId;
    private AccountStatus status;
    private String disabledReason;
    /** Ghi chú khi khoá (lý do OTHER hoặc bổ sung); có thể chứa PII nên không đưa vào sự kiện. */
    private String disabledNote;
    private Instant lastLoginAt;
    private final Instant createdAt;
    private Instant deletedAt;
    private final long version;
    private final List<UserIdentifier> identifiers;

    private UserAccount(UUID id, int tenantId, AccountStatus status, String disabledReason, Instant lastLoginAt,
                        Instant createdAt, Instant deletedAt, long version, List<UserIdentifier> identifiers) {
        this.id = Objects.requireNonNull(id);
        this.tenantId = tenantId;
        this.status = Objects.requireNonNull(status);
        this.disabledReason = disabledReason;
        this.lastLoginAt = lastLoginAt;
        this.createdAt = Objects.requireNonNull(createdAt);
        this.deletedAt = deletedAt;
        this.version = version;
        this.identifiers = new ArrayList<>(identifiers);
    }

    /** Đăng ký khách bằng SĐT đã xác thực OTP: tài khoản ACTIVE ngay. */
    public static UserAccount registerWithVerifiedPhone(UUID id, int tenantId, UserIdentifier phone, Instant now) {
        if (phone.type() != IdentifierType.PHONE || phone.verifiedAt() == null) {
            throw new DomainException(IdentityError.VALIDATION_FAILED, "Cần SĐT đã xác thực");
        }
        return new UserAccount(id, tenantId, AccountStatus.ACTIVE, null, null, now, null, 0, List.of(phone));
    }

    /** Nhân viên tạo lần đầu qua SSO (JIT): ACTIVE ngay, không có định danh SĐT/email (nguồn là IdP). */
    public static UserAccount registerFederated(UUID id, int tenantId, Instant now) {
        return new UserAccount(id, tenantId, AccountStatus.ACTIVE, null, null, now, null, 0, List.of());
    }

    /**
     * Nhân viên được admin tạo trước lần SSO đầu tiên (pre-provision): PENDING, không có định danh đăng nhập; chỉ
     * thành ACTIVE khi lần SSO đầu gắn được danh tính IdP ({@link #activateProvisioned}).
     */
    public static UserAccount provisionStaff(UUID id, int tenantId, Instant now) {
        return new UserAccount(id, tenantId, AccountStatus.PENDING, null, null, now, null, 0, List.of());
    }

    public static UserAccount reconstitute(UUID id, int tenantId, AccountStatus status, String disabledReason,
                                           Instant lastLoginAt, Instant createdAt, Instant deletedAt, long version,
                                           List<UserIdentifier> identifiers) {
        return reconstitute(id, tenantId, status, disabledReason, null, lastLoginAt, createdAt, deletedAt, version,
                identifiers);
    }

    public static UserAccount reconstitute(UUID id, int tenantId, AccountStatus status, String disabledReason,
                                           String disabledNote, Instant lastLoginAt, Instant createdAt,
                                           Instant deletedAt, long version, List<UserIdentifier> identifiers) {
        UserAccount a = new UserAccount(id, tenantId, status, disabledReason, lastLoginAt, createdAt, deletedAt,
                version, identifiers);
        a.disabledNote = disabledNote;
        return a;
    }

    public boolean canLogin() {
        return status == AccountStatus.ACTIVE;
    }

    /** @return true nếu có thay đổi cần lưu. */
    public boolean recordLogin(Instant now) {
        if (lastLoginAt == null || Duration.between(lastLoginAt, now).compareTo(LAST_LOGIN_RESOLUTION) >= 0) {
            lastLoginAt = now;
            return true;
        }
        return false;
    }

    /** @return {@code true} nếu chuyển PENDING sang ACTIVE (tài khoản đã kích hoạt thì bỏ qua). */
    public boolean activateProvisioned() {
        ensureNotDeleted();
        if (status == AccountStatus.PENDING) {
            status = AccountStatus.ACTIVE;
            return true;
        }
        return false;
    }

    public void lock() {
        ensureNotDeleted();
        if (status == AccountStatus.ACTIVE) {
            status = AccountStatus.LOCKED;
        }
    }

    public void unlock() {
        ensureNotDeleted();
        if (status == AccountStatus.LOCKED) {
            status = AccountStatus.ACTIVE;
        }
    }

    /** Không dùng từ trước {@code cutoff}: lần đăng nhập cuối (chưa đăng nhập lần nào thì lúc tạo) cũ hơn mốc. */
    public boolean inactiveSince(Instant cutoff) {
        return (lastLoginAt != null ? lastLoginAt : createdAt).isBefore(cutoff);
    }

    public void disable(String reason) {
        disable(reason, null);
    }

    public void disable(String reason, String note) {
        ensureNotDeleted();
        status = AccountStatus.DISABLED;
        disabledReason = reason;
        disabledNote = note;
    }

    /** @return {@code true} nếu tài khoản đang bị vô hiệu và vừa được kích hoạt lại */
    public boolean enable() {
        ensureNotDeleted();
        if (status != AccountStatus.DISABLED) {
            return false;
        }
        status = AccountStatus.ACTIVE;
        disabledReason = null;
        disabledNote = null;
        return true;
    }

    /**
     * Đặt định danh {@code type} bằng giá trị mới đã xác thực: thay ngay trên định danh đang dùng (giữ id, cờ chính),
     * hoặc thêm mới nếu chưa có (SĐT là định danh chính, email không).
     *
     * @return {@code true} nếu có thay đổi ({@code false} khi giá trị mới trùng giá trị hiện tại)
     */
    public boolean changeIdentifier(IdentifierType type, UUID newId, byte[] hash, byte[] enc, int keyVersion,
                                    Instant now) {
        ensureNotDeleted();
        var current = identifiers.stream()
                .filter(i -> i.type() == type && i.valueHash() != null && i.deletedAt() == null)
                .min((a, b) -> Boolean.compare(b.isPrimary(), a.isPrimary()));
        if (current.isPresent()) {
            if (java.util.Arrays.equals(current.get().valueHash(), hash)) {
                return false;
            }
            current.get().replace(hash, enc, keyVersion, now);
        } else {
            identifiers.add(UserIdentifier.verified(newId, type, hash, enc, keyVersion, type == IdentifierType.PHONE,
                    now));
        }
        return true;
    }

    /** Xoá theo NĐ13: không DELETE dòng, ẩn danh định danh và đặt DELETED. */
    public void anonymize(Instant now) {
        identifiers.forEach(identifier -> identifier.anonymize(now));
        status = AccountStatus.DELETED;
        deletedAt = now;
    }

    private void ensureNotDeleted() {
        if (status == AccountStatus.DELETED) {
            throw new DomainException(IdentityError.NOT_FOUND);
        }
    }

    public UUID id() {
        return id;
    }

    public int tenantId() {
        return tenantId;
    }

    public AccountStatus status() {
        return status;
    }

    public String disabledReason() {
        return disabledReason;
    }

    public String disabledNote() {
        return disabledNote;
    }

    public Instant lastLoginAt() {
        return lastLoginAt;
    }

    public Instant createdAt() {
        return createdAt;
    }

    public Instant deletedAt() {
        return deletedAt;
    }

    public long version() {
        return version;
    }

    public List<UserIdentifier> identifiers() {
        return Collections.unmodifiableList(identifiers);
    }
}
