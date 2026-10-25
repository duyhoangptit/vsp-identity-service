package vn.hsr.ticket.identity.mfa.infrastructure.client;

import java.time.Clock;
import java.time.Duration;
import java.time.Instant;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import vn.hsr.ticket.identity.mfa.api.OtpPurpose;
import vn.hsr.ticket.identity.mfa.api.OtpRecipient;
import vn.hsr.ticket.identity.mfa.domain.OtpSenderPort;
import vn.hsr.ticket.identity.shared.kernel.DomainException;
import vn.hsr.ticket.identity.shared.kernel.IdentityError;
import vn.hsr.ticket.identity.shared.kernel.Topics;
import vn.hsr.ticket.identity.shared.kernel.Ulid;
import vn.hsr.ticket.identity.shared.port.OutboxPort;
import vn.hsr.ticket.identity.shared.port.OutboxPort.OutboxMessage;
import vn.hsr.ticket.identity.shared.port.UnitOfWorkPort;

/**
 * Gửi OTP bằng một lệnh {@code NOTIFICATION_REQUESTED} lên topic duy nhất {@code <env>.}{@link
 * Topics#NOTIFICATION_OTP_REQUESTED} qua outbox, cho mọi kênh. Kênh mong muốn nằm trong
 * {@code delivery_profile.channels} (thứ tự ưu tiên); notification định tuyến, chọn mẫu theo kênh và chuyển kênh khi
 * lỗi. {@code recipient} chỉ chứa đúng nơi nhận được yêu cầu (không kèm PII thừa). Payload mang SĐT/email và mã OTP
 * nên KHÔNG được log.
 * TODO(notification-encryption): mã hoá {@code recipient} và {@code parameters} bằng JWE theo
 * docs/proposals/notification-otp-jwe-encryption.md. Tới lúc đó payload đang ở dạng rõ trong platform.outbox và Kafka.
 * TODO(notification-contract): xác nhận template_id, source_service, bắt buộc hay không của user_id, và định dạng
 * expiry_time (mẫu dùng "1 minute" dù language là vi).
 * TODO(notification-trace): trace_id đang sinh mới, cần lấy từ X-Correlation-Id của request.
 */
public class NotificationOtpSender implements OtpSenderPort {

    /** Mẫu theo mục đích, không theo kênh: notification tự chọn biến thể SMS/email/Zalo. */
    static final String TEMPLATE_ID = "tpl_auth_otp_v1";
    static final String EVENT_TYPE = "NOTIFICATION_REQUESTED";

    private final OutboxPort outbox;
    private final UnitOfWorkPort unitOfWork;
    private final Clock clock;
    private final String env;
    private final String sourceService;

    public NotificationOtpSender(OutboxPort outbox, UnitOfWorkPort unitOfWork, Clock clock, String env,
                                 String sourceService) {
        this.outbox = outbox;
        this.unitOfWork = unitOfWork;
        this.clock = clock;
        this.env = env;
        this.sourceService = sourceService;
    }

    @Override
    public void send(OtpRecipient to, List<String> channels, String code, OtpPurpose purpose, Duration ttl) {
        Instant now = clock.instant();
        String eventId = "evt_" + Ulid.toString(Ulid.next(clock));

        Map<String, Object> deliveryProfile = new LinkedHashMap<>();
        deliveryProfile.put("channels", List.copyOf(channels));
        deliveryProfile.put("is_otp", true);
        deliveryProfile.put("priority", "HIGH");
        deliveryProfile.put("ttl_seconds", ttl.toSeconds());
        deliveryProfile.put("retry_count", 0);

        Map<String, Object> recipient = new LinkedHashMap<>();
        if (to.phone() != null) {
            recipient.put("phone_number", to.phone());
        } else {
            recipient.put("email", to.email());
        }

        Map<String, Object> parameters = new LinkedHashMap<>();
        parameters.put("otp_code", code);
        parameters.put("purpose", purpose.name());
        parameters.put("expiry_time", Math.max(1, ttl.toMinutes()) + " phut");

        Map<String, Object> content = new LinkedHashMap<>();
        content.put("template_id", TEMPLATE_ID);
        content.put("language", "vi");
        content.put("parameters", parameters);

        Map<String, Object> event = new LinkedHashMap<>();
        event.put("event_id", eventId);
        event.put("event_type", EVENT_TYPE);
        event.put("trace_id", "trace_" + Ulid.toString(Ulid.next(clock)));
        event.put("timestamp", now.toString());
        event.put("env", env);
        event.put("source_service", sourceService);
        event.put("delivery_profile", deliveryProfile);
        event.put("recipient", recipient);
        event.put("payload", content);

        try {
            unitOfWork.run(() -> outbox.append(new OutboxMessage("OtpNotification", eventId,
                    Topics.NOTIFICATION_OTP_REQUESTED, EVENT_TYPE, eventId, event)));
        } catch (DomainException e) {
            throw e;
        } catch (RuntimeException e) {
            throw new DomainException(IdentityError.DEPENDENCY_UNAVAILABLE);
        }
    }
}
