package com.vsp.identity.mfa.infrastructure.client;

import java.time.Duration;
import java.util.List;
import org.slf4j.Logger;
import org.slf4j.LoggerFactory;
import com.vsp.identity.mfa.api.OtpPurpose;
import com.vsp.identity.mfa.api.OtpRecipient;
import com.vsp.identity.mfa.domain.OtpSenderPort;

/** Chỉ dành cho local: ghi mã OTP và nơi nhận vào log. KHÔNG dùng ở môi trường thật. */
public class LoggingOtpSender implements OtpSenderPort {

    private static final Logger LOG = LoggerFactory.getLogger(LoggingOtpSender.class);

    @Override
    public void send(OtpRecipient to, List<String> channels, String code, OtpPurpose purpose, Duration ttl) {
        LOG.warn("[LOCAL-ONLY] OTP {} qua {} cho {}: {}", purpose, channels,
                to.phone() != null ? to.phone() : to.email(), code);
    }
}
