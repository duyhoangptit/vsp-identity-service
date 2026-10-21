package vn.hsr.ticket.identity.mfa.domain;

import vn.hsr.ticket.identity.mfa.api.OtpPurpose;

/** Gửi OTP qua SMS Brandname (hoặc kênh khác). Ném DomainException DEPENDENCY_UNAVAILABLE khi nhà cung cấp lỗi. */
public interface OtpSenderPort {

    void send(String phoneE164, String code, OtpPurpose purpose);
}
