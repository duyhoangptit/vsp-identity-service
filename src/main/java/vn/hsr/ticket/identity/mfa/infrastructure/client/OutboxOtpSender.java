package vn.hsr.ticket.identity.mfa.infrastructure.client;

import java.time.Clock;
import java.time.Duration;
import java.time.Instant;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import vn.hsr.ticket.identity.mfa.api.OtpPurpose;
import vn.hsr.ticket.identity.mfa.domain.OtpSenderPort;
import vn.hsr.ticket.identity.shared.kernel.DomainException;
import vn.hsr.ticket.identity.shared.kernel.IdentityError;
import vn.hsr.ticket.identity.shared.kernel.Topics;
import vn.hsr.ticket.identity.shared.kernel.Ulid;
import vn.hsr.ticket.identity.shared.port.OutboxPort;
import vn.hsr.ticket.identity.shared.port.OutboxPort.OutboxMessage;
import vn.hsr.ticket.identity.shared.port.UnitOfWorkPort;

/**
 * Gửi OTP bằng cách phát lệnh {@code NOTIFICATION_REQUESTED} lên topic {@code <env>.}{@link Topics#NOTIFICATION_OTP_SMS} qua outbox,
 * hệ thống notification vệ tinh nhận và gửi SMS. Payload mang SĐT và mã OTP nên KHÔNG được log.
 * TODO(notification-encryption): mã hoá SĐT và mã OTP bằng JWE theo docs/proposals/notification-otp-jwe-encryption.md. Tới lúc đó payload đang ở dạng rõ trong platform.outbox và Kafka.
 * TODO(notification-contract): xác nhận template_id, source_service, bắt buộc hay không của title/body/user_id,
 * và định dạng expiry_time (mẫu dùng "1 minute" dù language là vi).
 * TODO(notification-trace): trace_id đang sinh mới, cần lấy từ X-Correlation-Id của request.
 */
public class OutboxOtpSender implements OtpSenderPort {

    static final String TEMPLATE_ID = "tpl_auth_sms_otp_v1";
    static final String EVENT_TYPE = "NOTIFICATION_REQUESTED";

    private final OutboxPort outbox;
    private final UnitOfWorkPort unitOfWork;
    private final Clock clock;
    private final String env;
    private final String sourceService;

    public OutboxOtpSender(OutboxPort outbox, UnitOfWorkPort unitOfWork, Clock clock, String env,
                           String sourceService) {
        this.outbox = outbox;
        this.unitOfWork = unitOfWork;
        this.clock = clock;
        this.env = env;
        this.sourceService = sourceService;
    }

    @Override
    public void send(String phoneE164, String code, OtpPurpose purpose, Duration ttl) {
        Instant now = clock.instant();
        String eventId = "evt_" + Ulid.toString(Ulid.next(clock));
        long minutes = Math.max(1, ttl.toMinutes());

        Map<String, Object> deliveryProfile = new LinkedHashMap<>();
        deliveryProfile.put("channels", List.of("sms"));
        deliveryProfile.put("is_otp", true);
        deliveryProfile.put("priority", "HIGH");
        deliveryProfile.put("ttl_seconds", ttl.toSeconds());
        deliveryProfile.put("retry_count", 0);

        Map<String, Object> parameters = new LinkedHashMap<>();
        parameters.put("otp_code", code);
        parameters.put("expiry_time", minutes + " phut");

        Map<String, Object> content = new LinkedHashMap<>();
        content.put("template_id", TEMPLATE_ID);
        content.put("language", "vi");
        content.put("title", "Mã xác thực OTP");
        content.put("body", "Ma OTP cua ban la " + code + ". Hieu luc trong " + minutes
                + " phut. Khong chia se ma nay cho ai.");
        content.put("parameters", parameters);

        Map<String, Object> event = new LinkedHashMap<>();
        event.put("event_id", eventId);
        event.put("event_type", EVENT_TYPE);
        event.put("trace_id", "trace_" + Ulid.toString(Ulid.next(clock)));
        event.put("timestamp", now.toString());
        event.put("env", env);
        event.put("source_service", sourceService);
        event.put("delivery_profile", deliveryProfile);
        event.put("recipient", Map.of("phone_number", phoneE164));
        event.put("payload", content);

        try {
            unitOfWork.run(() -> outbox.append(
                    new OutboxMessage("OtpNotification", eventId, Topics.NOTIFICATION_OTP_SMS, EVENT_TYPE, eventId, event)));
        } catch (DomainException e) {
            throw e;
        } catch (RuntimeException e) {
            throw new DomainException(IdentityError.DEPENDENCY_UNAVAILABLE);
        }
    }
}
