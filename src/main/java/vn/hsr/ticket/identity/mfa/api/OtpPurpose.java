package vn.hsr.ticket.identity.mfa.api;

public enum OtpPurpose {
    LOGIN, STEP_UP, RECOVERY,
    /** Xác thực SĐT/email mới khi khách đổi định danh liên lạc. */
    IDENTIFIER_CHANGE
}
