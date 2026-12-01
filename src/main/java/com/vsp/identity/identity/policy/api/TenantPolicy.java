package com.vsp.identity.policy.api;

import java.time.Duration;
import java.util.List;
import java.util.Map;
import java.util.Objects;
import java.util.Set;

/**
 * Policy hiện hành của một tenant (CLAUDE.md mục 6), đã kiểm hợp lệ. Chỉ chứa các khối đang được dùng; khối khác trong
 * YAML (lockout, otp, pin, ...) và các khoá khác {@code password.enabled} của khối password được bỏ qua tới khi có use
 * case đọc. Trường YAML thiếu nhận giá trị của
 * {@link #defaults(String)}, nên tenant chưa có dòng {@code tenant_policy} chạy đúng như thiết kế đã chốt.
 *
 * @param version       version của dòng {@code tenant_policy}; 0 là bộ mặc định (chưa có policy ACTIVE)
 * @param partnerScopes {@code partnerChannels.<KÊNH>.scopes}; kênh không khai dùng {@link #DEFAULT_PARTNER_SCOPES}
 */
public record TenantPolicy(int version, Session session, Mfa mfa, StepUp stepUp, Roles roles, Sso sso,
                           Password password, Map<String, List<String>> partnerScopes) {

    public static final String TRIGGER_NEW_DEVICE = "NEW_DEVICE";
    public static final Set<String> KNOWN_TRIGGERS = Set.of(TRIGGER_NEW_DEVICE, "GEO_VELOCITY", "SENSITIVE_ACTION");
    public static final List<String> DEFAULT_PARTNER_SCOPES = List.of("booking:self");

    public TenantPolicy {
        Objects.requireNonNull(session);
        Objects.requireNonNull(mfa);
        Objects.requireNonNull(stepUp);
        Objects.requireNonNull(roles);
        Objects.requireNonNull(sso);
        Objects.requireNonNull(password);
        partnerScopes = Map.copyOf(partnerScopes);
    }

    /**
     * @param idleTtl     null: không giới hạn thời gian không hoạt động
     * @param absoluteTtl null: dùng thời hạn mặc định của luồng đăng nhập
     */
    public record Session(int maxActivePerUser, Duration idleTtl, Duration absoluteTtl) {
    }

    /** {@code mfa.triggers}: tín hiệu buộc đăng nhập mật khẩu qua yếu tố thứ hai. */
    public record Mfa(Set<String> triggers) {
        public Mfa {
            triggers = Set.copyOf(triggers);
        }

        public boolean triggeredBy(String trigger) {
            return triggers.contains(trigger);
        }
    }

    /** {@code stepUp.maxAge}: thao tác nhạy cảm cần lần xác thực gần nhất không cũ hơn mức này. */
    public record StepUp(Duration maxAge) {
    }

    /**
     * {@code roles.mfaSetupDeadline}: hạn để vai trò nhạy cảm đã duyệt có phiên MFA, quá thì khoá.
     * {@code roles.fourEyesApproval}: gán vai trò nhạy cảm cần người thứ hai duyệt; {@code false} thì người gán áp dụng
     * ngay (vẫn cần MFA). Thiếu trường thì {@code true}.
     */
    public record Roles(Duration mfaSetupDeadline, boolean fourEyesApproval) {
    }

    /** {@code sso.requireAmr}: id_token phải chứa đủ các giá trị này; {@code sso.jitProvision}: tự tạo tài khoản. */
    public record Sso(List<String> requireAmr, boolean jitProvision) {
        public Sso {
            requireAmr = List.copyOf(requireAmr);
        }
    }

    /**
     * {@code password.enabled}: nhân viên được đăng nhập bằng mã NV + mật khẩu song song SSO. Mặc định tắt; realm khách
     * không đọc cờ này (luồng mật khẩu của khách luôn có).
     */
    public record Password(boolean enabled) {
    }

    public List<String> partnerScopesOf(String channel) {
        return partnerScopes.getOrDefault(channel, DEFAULT_PARTNER_SCOPES);
    }

    /** Giá trị đã chốt ở mục 6, theo loại realm ({@code STAFF}, {@code CUSTOMER}, ...). */
    public static TenantPolicy defaults(String realmType) {
        boolean staff = "STAFF".equals(realmType);
        return new TenantPolicy(0,
                staff ? new Session(3, Duration.ofMinutes(30), Duration.ofHours(8)) : new Session(5, null, null),
                new Mfa(staff ? Set.of() : Set.of(TRIGGER_NEW_DEVICE)),
                new StepUp(Duration.ofMinutes(10)),
                new Roles(Duration.ofDays(7), true),
                new Sso(List.of("mfa"), true),
                new Password(false),
                Map.of());
    }
}
