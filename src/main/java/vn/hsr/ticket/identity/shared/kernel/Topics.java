package vn.hsr.ticket.identity.shared.kernel;

/** Tên topic Kafka theo mẫu {@code <miền>.<thực thể>.<sự kiện>.v<N>} (CLAUDE.md mục 9). */
public final class Topics {

    public static final String USER_REGISTERED = "identity.user.registered.v1";
    public static final String CONTACTS_ACCESSED = "identity.contacts.accessed.v1";
    public static final String CREDENTIAL_CHANGED = "identity.credential.changed.v1";
    public static final String USER_DISABLED = "identity.user.disabled.v1";
    public static final String LOGIN_SUCCEEDED = "identity.auth.login_succeeded.v1";
    public static final String LOGIN_FAILED = "identity.auth.login_failed.v1";
    public static final String TOKEN_REUSE_DETECTED = "identity.auth.token_reuse_detected.v1";
    public static final String SESSION_REVOKED = "identity.session.revoked.v1";
    public static final String ROLE_ASSIGNED = "identity.role.assigned.v1";
    public static final String ROLE_REVOKED = "identity.role.revoked.v1";

    private Topics() {
    }
}
