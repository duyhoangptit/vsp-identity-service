package vn.hsr.ticket.identity.shared.infrastructure.config;

import java.time.Duration;
import java.util.List;
import org.springframework.boot.context.properties.ConfigurationProperties;

/**
 * Cấu hình {@code identity.*}. Khoá bí mật lấy từ biến môi trường hoặc Vault, không bao giờ commit.
 * Giá trị mặc định trong application-local.yml chỉ dành cho máy dev. {@code env} (dev, uat, prod...) là tiền tố
 * topic Kafka và trường env của lệnh notification.
 */
@ConfigurationProperties(prefix = "identity")
public record IdentityProperties(String env, Pii pii, Jwt jwt, Otp otp, Sms sms, Notification notification,
                                 Passenger passenger) {

    /** Khoá PII: AES-256 (32 byte) và khoá HMAC cho blind index, mã hoá base64. */
    public record Pii(String encryptionKeyBase64, int keyVersion, String blindIndexKeyBase64) {
    }

    /** Khoá ký JWT. Local dùng khoá EC sinh khi khởi động nếu để trống; môi trường thật nạp từ Vault (TODO). */
    public record Jwt(String keyId, String privateKeyPemPath, String publicKeyPemPath) {
    }

    /**
     * {@code phoneChannels}/{@code emailChannels}: kênh mong muốn theo thứ tự ưu tiên cho OTP gửi tới SĐT/email, vd
     * {@code [ZALO, SMS]}. Để trống thì SĐT là {@code [SMS]}, email là {@code [EMAIL]}.
     */
    public record Otp(Integer maxAttempts, Duration ttl, List<String> phoneChannels, List<String> emailChannels) {
    }

    /**
     * Passenger là chủ danh mục consent. {@code baseUrl} có giá trị thì gọi passenger (có cache); để trống thì dùng
     * {@code consents} cố định, chỉ cho local/dev. {@code consentCheckEnabled=false} tạm bỏ đối chiếu consent với
     * danh mục (TODO(consent-catalog)); mặc định bật.
     */
    public record Passenger(String baseUrl, List<Purpose> consents, Boolean consentCheck) {

        public boolean consentCheckEnabled() {
            return consentCheck == null || consentCheck;
        }
    }

    public record Purpose(String code, boolean required, String policyVersion) {
    }

    /**
     * Hệ thống notification vệ tinh nhận lệnh qua Kafka. {@code sourceService} đặt vào trường source_service của lệnh. TODO(notification-contract): chờ giá trị chốt.
     */
    public record Notification(String sourceService) {
    }

    /** {@code provider=log} chỉ ghi log mã OTP (local); {@code provider=kafka} gửi lệnh sang hệ thống notification. */
    public record Sms(String provider) {
    }
}
