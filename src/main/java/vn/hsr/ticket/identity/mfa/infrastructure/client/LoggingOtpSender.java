package vn.hsr.ticket.identity.mfa.infrastructure.client;

import org.slf4j.Logger;
import org.slf4j.LoggerFactory;
import java.time.Duration;
import vn.hsr.ticket.identity.mfa.api.OtpPurpose;
import vn.hsr.ticket.identity.mfa.domain.OtpSenderPort;

/**
 * Chỉ dành cho local: ghi mã OTP vào log. KHÔNG dùng ở môi trường thật.
 * TODO(sms): cài đặt nhà cung cấp SMS Brandname (chưa chọn nhà cung cấp) thay cho lớp này.
 */
public class LoggingOtpSender implements OtpSenderPort {

    private static final Logger LOG = LoggerFactory.getLogger(LoggingOtpSender.class);

    @Override
    public void send(String phoneE164, String code, OtpPurpose purpose, Duration ttl) {
        LOG.warn("[LOCAL-ONLY] OTP {} cho {}: {}", purpose, phoneE164, code);
    }
}
