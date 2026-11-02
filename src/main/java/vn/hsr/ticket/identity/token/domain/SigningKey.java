package vn.hsr.ticket.identity.token.domain;

import java.time.Instant;
import java.util.Objects;

/**
 * Một khoá ký JWT của realm (bảng {@code signing_key}, CLAUDE.md mục 5.4). Khoá riêng không nằm ở đây:
 * {@code privateKeyRef} trỏ tới nơi giữ khoá (Vault Transit), chỉ có khoá công khai dạng PEM (SPKI).
 * Vòng đời: PENDING (đã vào JWKS, chưa ký) → ACTIVE (đúng một khoá mỗi realm) → VERIFY_ONLY (còn trong JWKS cho token
 * đã ký) → RETIRED (gỡ khỏi JWKS).
 */
public record SigningKey(int tenantId, String kid, String publicKeyPem, String privateKeyRef, Status status,
                         Instant publishAt, Instant signFromAt, Instant signUntilAt, Instant retireAt) {

    public enum Status { PENDING, ACTIVE, VERIFY_ONLY, RETIRED }

    public SigningKey {
        Objects.requireNonNull(kid);
        Objects.requireNonNull(publicKeyPem);
        Objects.requireNonNull(privateKeyRef);
        Objects.requireNonNull(status);
        Objects.requireNonNull(publishAt);
    }

    /** Có trong JWKS: mọi trạng thái trừ RETIRED. */
    public boolean published() {
        return status != Status.RETIRED;
    }

    public SigningKey activate(Instant at) {
        return new SigningKey(tenantId, kid, publicKeyPem, privateKeyRef, Status.ACTIVE, publishAt, at, null, null);
    }

    public SigningKey stopSigning(Instant at, Instant retireAt) {
        return new SigningKey(tenantId, kid, publicKeyPem, privateKeyRef, Status.VERIFY_ONLY, publishAt, signFromAt,
                at, retireAt);
    }

    public SigningKey retire() {
        return new SigningKey(tenantId, kid, publicKeyPem, privateKeyRef, Status.RETIRED, publishAt, signFromAt,
                signUntilAt, retireAt);
    }
}
