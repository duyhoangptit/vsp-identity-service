package vn.hsr.ticket.identity.auth.domain;

/**
 * Danh tính đã xác minh từ id_token của Google/Apple. Khoá liên kết là {@code (provider, issuer, subject)}; email chỉ
 * để tham khảo, không bao giờ dùng để tự gộp tài khoản (Apple "Hide My Email", email chưa xác thực, CLAUDE.md 7.5).
 */
public record SocialIdentity(String provider, String issuer, String subject, String email, boolean emailVerified) {

    @Override
    public String toString() {
        return "SocialIdentity[provider=" + provider + "]";
    }
}
