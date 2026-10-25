package vn.hsr.ticket.identity.mfa.infrastructure.client;

import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.assertThatThrownBy;

import java.time.Duration;
import java.util.List;
import java.util.Map;
import org.junit.jupiter.api.Test;
import vn.hsr.ticket.identity.mfa.api.OtpPurpose;
import vn.hsr.ticket.identity.mfa.api.OtpRecipient;
import vn.hsr.ticket.identity.shared.kernel.DomainException;
import vn.hsr.ticket.identity.shared.kernel.IdentityError;
import vn.hsr.ticket.identity.support.Fakes;

class NotificationOtpSenderTest {

    private static final String TOPIC = "notification.otp.requested.v1";

    private final Fakes.CapturingOutbox outbox = new Fakes.CapturingOutbox();
    private final NotificationOtpSender sender = new NotificationOtpSender(outbox, new Fakes.DirectUnitOfWork(),
            new Fakes.MutableClock(), "dev", "identity_service");

    @SuppressWarnings("unchecked")
    private Map<String, Object> only() {
        assertThat(outbox.messages).hasSize(1);
        var message = outbox.messages.get(0);
        assertThat(message.topic()).isEqualTo(TOPIC)
                // Khớp ck_outbox_topic của platform.outbox, nếu không ghi outbox lỗi trên Postgres thật.
                .matches("^[a-z0-9]+\\.[a-z0-9_]+\\.[a-z0-9_]+\\.v[0-9]+$");
        Map<String, Object> event = (Map<String, Object>) message.payload();
        assertThat(event.get("event_id")).isEqualTo(message.partitionKey());
        return event;
    }

    @SuppressWarnings("unchecked")
    @Test
    void otp_toi_sdt_mot_topic_kenh_nam_trong_payload_theo_thu_tu_uu_tien() {
        sender.send(OtpRecipient.phone("+84901234567"), List.of("ZALO", "SMS"), "123456", OtpPurpose.LOGIN,
                Duration.ofMinutes(5));

        Map<String, Object> event = only();
        assertThat(event).containsEntry("event_type", "NOTIFICATION_REQUESTED")
                .containsEntry("env", "dev").containsEntry("source_service", "identity_service");
        assertThat((Map<String, Object>) event.get("delivery_profile"))
                .containsEntry("channels", List.of("ZALO", "SMS")).containsEntry("is_otp", true)
                .containsEntry("ttl_seconds", 300L).containsEntry("priority", "HIGH");
        // Chỉ đúng nơi nhận được yêu cầu, không kèm PII thừa.
        assertThat((Map<String, Object>) event.get("recipient")).containsExactly(Map.entry("phone_number", "+84901234567"));
        var payload = (Map<String, Object>) event.get("payload");
        assertThat(payload).containsEntry("template_id", "tpl_auth_otp_v1").doesNotContainKeys("body", "title");
        assertThat((Map<String, Object>) payload.get("parameters")).containsEntry("otp_code", "123456")
                .containsEntry("purpose", "LOGIN").containsEntry("expiry_time", "5 phut");
    }

    @SuppressWarnings("unchecked")
    @Test
    void otp_toi_email_dung_cung_topic() {
        sender.send(OtpRecipient.email("khach@example.com"), List.of("EMAIL"), "654321",
                OtpPurpose.IDENTIFIER_CHANGE, Duration.ofMinutes(5));

        Map<String, Object> event = only();
        assertThat((Map<String, Object>) event.get("delivery_profile")).containsEntry("channels", List.of("EMAIL"));
        assertThat((Map<String, Object>) event.get("recipient")).containsExactly(Map.entry("email", "khach@example.com"));
    }

    @Test
    void ghi_outbox_loi_thi_bao_phu_thuoc_khong_san_sang() {
        outbox.failOn(TOPIC);

        assertThatThrownBy(() -> sender.send(OtpRecipient.phone("+84901234567"), List.of("SMS"), "123456",
                OtpPurpose.LOGIN, Duration.ofMinutes(5))).isInstanceOfSatisfying(DomainException.class,
                e -> assertThat(e.error()).isEqualTo(IdentityError.DEPENDENCY_UNAVAILABLE));
    }

    @Test
    void noi_nhan_phai_dung_mot_trong_sdt_hoac_email() {
        assertThatThrownBy(() -> new OtpRecipient(null, null)).isInstanceOf(DomainException.class);
        assertThatThrownBy(() -> new OtpRecipient("+84901234567", "a@b.vn")).isInstanceOf(DomainException.class);
    }
}
