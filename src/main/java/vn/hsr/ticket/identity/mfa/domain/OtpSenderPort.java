package vn.hsr.ticket.identity.mfa.domain;

import java.time.Duration;
import vn.hsr.ticket.identity.mfa.api.OtpPurpose;

/**
 * Yêu cầu gửi OTP tới người dùng (SMS, kênh khác). {@code ttl} là thời gian hiệu lực của mã, để nội dung tin
 * và hệ thống gửi biết khi nào bỏ lệnh quá hạn. Ném DomainException DEPENDENCY_UNAVAILABLE khi không giao được lệnh.
 */
public interface OtpSenderPort {

    void send(String phoneE164, String code, OtpPurpose purpose, Duration ttl);
}
