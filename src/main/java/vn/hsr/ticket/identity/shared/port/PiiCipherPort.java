package vn.hsr.ticket.identity.shared.port;

/**
 * Mã hoá PII và blind index. Adapter dùng AES-256-GCM và HMAC-SHA256, khoá lấy từ Vault (hoặc cấu hình local).
 * Dữ liệu cần tìm khớp chính xác (SĐT, email) dùng {@link #blindIndex}, dữ liệu cần hiển thị lại dùng mã hoá.
 */
public interface PiiCipherPort {

    /** HMAC-SHA256 của giá trị đã chuẩn hoá, tách theo {@code context} để cùng giá trị khác ngữ cảnh cho hash khác nhau. */
    byte[] blindIndex(String context, String normalizedValue);

    EncryptedValue encrypt(String plaintext);

    String decrypt(byte[] ciphertext, int keyVersion);

    record EncryptedValue(byte[] ciphertext, int keyVersion) {
    }
}
