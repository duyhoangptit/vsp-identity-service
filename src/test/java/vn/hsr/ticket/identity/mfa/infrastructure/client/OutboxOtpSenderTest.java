package vn.hsr.ticket.identity.mfa.infrastructure.client;

import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.assertThatThrownBy;

import java.time.Duration;
import java.util.List;
import java.util.Map;
import org.junit.jupiter.api.Test;
import vn.hsr.ticket.identity.mfa.api.OtpPurpose;
import vn.hsr.ticket.identity.shared.kernel.DomainException;
import vn.hsr.ticket.identity.shared.kernel.IdentityError;
import vn.hsr.ticket.identity.support.Fakes;

class OutboxOtpSenderTest {

    private final Fakes.CapturingOutbox outbox = new Fakes.CapturingOutbox();
    private final Fakes.DirectUnitOfWork uow = new Fakes.DirectUnitOfWork();
    private final OutboxOtpSender sender =
            new OutboxOtpSender(outbox, uow, new Fakes.MutableClock(), "dev", "identity_service");

    @SuppressWarnings("unchecked")
    @Test
    void gui_lenh_sms_len_topic_otp_voi_dung_schema() {
        sender.send("+84901234567", "123456", OtpPurpose.LOGIN, Duration.ofMinutes(5));

        assertThat(outbox.messages).hasSize(1);
        var message = outbox.messages.get(0);
        assertThat(message.topic()).isEqualTo("notification.otp.sms.v1")
                // Khớp ck_outbox_topic của platform.outbox, nếu không ghi outbox lỗi trên Postgres thật.
                .matches("^[a-z0-9]+\\.[a-z0-9_]+\\.[a-z0-9_]+\\.v[0-9]+$");
        Map<String, Object> event = (Map<String, Object>) message.payload();
        assertThat(event).containsEntry("event_type", "NOTIFICATION_REQUESTED")
                .containsEntry("env", "dev").containsEntry("source_service", "identity_service");
        assertThat(event.get("event_id")).isEqualTo(message.partitionKey());
        var profile = (Map<String, Object>) event.get("delivery_profile");
        assertThat(profile).containsEntry("channels", List.of("sms")).containsEntry("is_otp", true)
                .containsEntry("ttl_seconds", 300L).containsEntry("priority", "HIGH");
        assertThat((Map<String, Object>) event.get("recipient")).containsEntry("phone_number", "+84901234567");
        var payload = (Map<String, Object>) event.get("payload");
        assertThat(((Map<String, Object>) payload.get("parameters"))).containsEntry("otp_code", "123456")
                .containsEntry("expiry_time", "5 phut");
        assertThat((String) payload.get("body")).contains("123456").contains("5 phut");
    }

    @Test
    void ghi_outbox_loi_thi_bao_phu_thuoc_khong_san_sang() {
        outbox.failOn("notification.otp.sms.v1");

        assertThatThrownBy(() -> sender.send("+84901234567", "123456", OtpPurpose.LOGIN, Duration.ofMinutes(5)))
                .isInstanceOfSatisfying(DomainException.class,
                        e -> assertThat(e.error()).isEqualTo(IdentityError.DEPENDENCY_UNAVAILABLE));
    }
}
