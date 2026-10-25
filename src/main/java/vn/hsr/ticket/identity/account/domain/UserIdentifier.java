package vn.hsr.ticket.identity.account.domain;

import java.time.Instant;
import java.util.Objects;
import java.util.UUID;

/**
 * Định danh đăng nhập. Giá trị gốc không nằm trong domain: chỉ có blind index (để tìm) và bản mã hoá (để hiển thị).
 * Sau khi ẩn danh hoá cả hai về null.
 */
public final class UserIdentifier {

    private final UUID id;
    private final IdentifierType type;
    private byte[] valueHash;
    private byte[] valueEnc;
    private int encKeyVersion;
    private final boolean primary;
    private Instant verifiedAt;
    private Instant deletedAt;

    public UserIdentifier(UUID id, IdentifierType type, byte[] valueHash, byte[] valueEnc, int encKeyVersion,
                          boolean primary, Instant verifiedAt, Instant deletedAt) {
        this.id = Objects.requireNonNull(id);
        this.type = Objects.requireNonNull(type);
        this.valueHash = valueHash;
        this.valueEnc = valueEnc;
        this.encKeyVersion = encKeyVersion;
        this.primary = primary;
        this.verifiedAt = verifiedAt;
        this.deletedAt = deletedAt;
    }

    public static UserIdentifier verified(UUID id, IdentifierType type, byte[] valueHash, byte[] valueEnc,
                                          int encKeyVersion, boolean primary, Instant now) {
        return new UserIdentifier(id, type, valueHash, valueEnc, encKeyVersion, primary, now, null);
    }

    /** Thay giá trị bằng giá trị mới vừa xác thực OTP (đổi SĐT/email). Giá trị cũ không được giữ lại. */
    void replace(byte[] newHash, byte[] newEnc, int newKeyVersion, Instant now) {
        this.valueHash = newHash;
        this.valueEnc = newEnc;
        this.encKeyVersion = newKeyVersion;
        this.verifiedAt = now;
    }

    /** Ẩn danh hoá theo NĐ13: xoá giá trị, giữ khoá để audit. */
    void anonymize(Instant now) {
        this.valueHash = null;
        this.valueEnc = null;
        this.deletedAt = now;
    }

    public UUID id() {
        return id;
    }

    public IdentifierType type() {
        return type;
    }

    public byte[] valueHash() {
        return valueHash;
    }

    public byte[] valueEnc() {
        return valueEnc;
    }

    public int encKeyVersion() {
        return encKeyVersion;
    }

    public boolean isPrimary() {
        return primary;
    }

    public Instant verifiedAt() {
        return verifiedAt;
    }

    public Instant deletedAt() {
        return deletedAt;
    }
}
