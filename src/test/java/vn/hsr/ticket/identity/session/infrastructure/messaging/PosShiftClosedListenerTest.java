package vn.hsr.ticket.identity.session.infrastructure.messaging;

import static org.assertj.core.api.Assertions.assertThatThrownBy;
import static org.mockito.ArgumentMatchers.any;
import static org.mockito.ArgumentMatchers.anyString;
import static org.mockito.Mockito.mock;
import static org.mockito.Mockito.never;
import static org.mockito.Mockito.verify;

import java.time.Instant;
import java.util.UUID;
import org.junit.jupiter.api.Test;
import tools.jackson.databind.json.JsonMapper;
import vn.hsr.ticket.identity.session.api.SessionApi;

class PosShiftClosedListenerTest {

    private final SessionApi sessions = mock(SessionApi.class);
    private final PosShiftClosedListener listener = new PosShiftClosedListener(sessions, JsonMapper.builder().build());

    @Test
    void thu_hoi_phien_pos_mo_truoc_gio_chot_ca() {
        UUID staff = UUID.randomUUID();

        listener.onMessage("{\"eventId\":\"e1\",\"shiftId\":\"s1\",\"staffUserId\":\"" + staff
                + "\",\"closedAt\":\"2026-10-25T10:00:00Z\"}");

        verify(sessions).revokeChannel(staff, "POS", Instant.parse("2026-10-25T10:00:00Z"), "SHIFT_CLOSED");
    }

    @Test
    void thieu_hoac_sai_truong_vao_dlt_ngay() {
        for (String bad : new String[] {"khong-phai-json", "{\"closedAt\":\"2026-10-25T10:00:00Z\"}",
                "{\"staffUserId\":\"" + UUID.randomUUID() + "\"}",
                "{\"staffUserId\":\"abc\",\"closedAt\":\"2026-10-25T10:00:00Z\"}",
                "{\"staffUserId\":\"" + UUID.randomUUID() + "\",\"closedAt\":\"hom-qua\"}"}) {
            assertThatThrownBy(() -> listener.onMessage(bad)).isInstanceOf(IllegalArgumentException.class);
        }
        verify(sessions, never()).revokeChannel(any(), anyString(), any(), anyString());
    }
}
