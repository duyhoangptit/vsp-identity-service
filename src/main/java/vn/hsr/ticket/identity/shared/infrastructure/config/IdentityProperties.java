package vn.hsr.ticket.identity.shared.infrastructure.config;

import java.time.Duration;
import java.util.List;
import org.springframework.boot.context.properties.ConfigurationProperties;

/**
 * Cấu hình {@code identity.*}. Khoá bí mật lấy từ biến môi trường hoặc Vault, không bao giờ commit.
 * Giá trị mặc định trong application-local.yml chỉ dành cho máy dev.
 */
@ConfigurationProperties(prefix = "identity")
public record IdentityProperties(Pii pii, Jwt jwt, Otp otp, Sms sms, Passenger passenger) {

    /** Khoá PII: AES-256 (32 byte) và khoá HMAC cho blind index, mã hoá base64. */
    public record Pii(String encryptionKeyBase64, int keyVersion, String blindIndexKeyBase64) {
    }

    /** Khoá ký JWT. Local dùng khoá EC sinh khi khởi động nếu để trống; môi trường thật nạp từ Vault (TODO). */
    public record Jwt(String keyId, String privateKeyPemPath, String publicKeyPemPath) {
    }

    public record Otp(Integer maxAttempts, Duration ttl) {
    }

    /**
     * Passenger là chủ danh mục consent. {@code baseUrl} có giá trị thì gọi passenger (có cache); để trống thì dùng
     * {@code consents} cố định, chỉ cho local/dev.
     */
    public record Passenger(String baseUrl, List<Purpose> consents) {
    }

    public record Purpose(String code, boolean required, String policyVersion) {
    }

    /** {@code provider=log} chỉ ghi log mã OTP (local). Nhà cung cấp SMS Brandname thật chưa được cài đặt. */
    public record Sms(String provider) {
    }
}
