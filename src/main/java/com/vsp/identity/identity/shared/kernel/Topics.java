package com.vsp.identity.shared.kernel;

import java.util.regex.Pattern;

/**
 * Tên topic logic theo mẫu {@code <miền>.<thực thể>.<sự kiện>.v<N>} (CLAUDE.md mục 9), là giá trị lưu ở
 * {@code platform.outbox.topic}. Topic thật trên Kafka có tiền tố môi trường: {@code <env>.<miền>.<thực thể>.<sự kiện>.v<N>},
 * do relay ghép bằng {@link #qualified} lúc đẩy.
 */
public final class Topics {

    private static final Pattern ENV = Pattern.compile("[a-z0-9]+");

    public static final String USER_REGISTERED = "identity.user.registered.v1";
    public static final String CONTACTS_ACCESSED = "identity.contacts.accessed.v1";
    /** customer-service tra cứu tài khoản khách qua {@code /internal/v1/customers} (lookup, detail). */
    public static final String CUSTOMER_ACCESSED = "identity.customer.accessed.v1";
    public static final String CREDENTIAL_CHANGED = "identity.credential.changed.v1";
    public static final String USER_DISABLED = "identity.user.disabled.v1";
    public static final String USER_ENABLED = "identity.user.enabled.v1";
    public static final String USER_ERASED = "identity.user.erased.v1";
    public static final String USER_PROVISIONED = "identity.user.provisioned.v1";
    public static final String CONTACT_CHANGED = "identity.user.contact_changed.v1";
    /** customer-service phát khi xoá dữ liệu cá nhân theo NĐ13; identity nghe để ẩn danh hoá tài khoản. */
    public static final String CUSTOMER_PII_ERASED = "customer.pii.erased.v1";
    /** POS (BC-10) phát khi chốt ca; identity nghe để thu hồi phiên POS của nhân viên ca đó (BR-101). */
    public static final String POS_SHIFT_CLOSED = "pos.shift.closed.v1";
    public static final String LOGIN_SUCCEEDED = "identity.auth.login_succeeded.v1";
    public static final String LOGIN_FAILED = "identity.auth.login_failed.v1";
    public static final String TOKEN_REUSE_DETECTED = "identity.auth.token_reuse_detected.v1";
    public static final String SESSION_REVOKED = "identity.session.revoked.v1";
    public static final String ROLE_ASSIGNED = "identity.role.assigned.v1";
    public static final String ROLE_REVOKED = "identity.role.revoked.v1";
    public static final String ROLE_RECERTIFICATION_DUE = "identity.role.recertification_due.v1";
    public static final String ROLE_RECERTIFIED = "identity.role.recertified.v1";
    public static final String ROLE_CHANGED = "identity.role.changed.v1";
    public static final String PERMISSION_CHANGED = "identity.permission.changed.v1";
    public static final String DEVICE_BOUND = "identity.device.bound.v1";
    public static final String DEVICE_REVOKED = "identity.device.revoked.v1";
    public static final String POLICY_CHANGED = "identity.policy.changed.v1";
    public static final String SIGNING_KEY_CREATED = "identity.signing_key.created.v1";
    public static final String SIGNING_KEY_ACTIVATED = "identity.signing_key.activated.v1";
    /**
     * Lệnh gửi OTP sang notification cho mọi kênh (SMS, email, Zalo, ...); kênh nằm trong payload, notification định
     * tuyến. Topic thật: {@code <env>.notification.otp.requested.v1}.
     */
    public static final String NOTIFICATION_OTP_REQUESTED = "notification.otp.requested.v1";

    /** Topic thật trên Kafka: {@code <env>.<topic logic>}. {@code env} chỉ gồm chữ thường và số, ví dụ dev, uat, prod. */
    public static String qualified(String env, String topic) {
        return requireEnv(env) + "." + topic;
    }

    public static String requireEnv(String env) {
        if (env == null || !ENV.matcher(env).matches()) {
            throw new IllegalArgumentException("identity.env phải gồm chữ thường và số, ví dụ dev, uat, prod");
        }
        return env;
    }

    private Topics() {
    }
}
