package com.vsp.identity.mfa.domain;

import java.time.Duration;
import java.util.List;
import com.vsp.identity.mfa.api.OtpPurpose;
import com.vsp.identity.mfa.api.OtpRecipient;

/**
 * Giao lệnh gửi OTP. {@code channels} là kênh mong muốn theo thứ tự ưu tiên; chọn và chuyển kênh là việc của bên
 * gửi (notification). {@code ttl} để nội dung tin và bên gửi bỏ lệnh quá hạn. Ném DomainException
 * DEPENDENCY_UNAVAILABLE khi không giao được lệnh.
 */
public interface OtpSenderPort {

    void send(OtpRecipient to, List<String> channels, String code, OtpPurpose purpose, Duration ttl);
}
