package vn.hsr.ticket.identity.account.infrastructure.messaging;

import static org.assertj.core.api.Assertions.assertThatThrownBy;
import static org.mockito.ArgumentMatchers.any;
import static org.mockito.Mockito.mock;
import static org.mockito.Mockito.never;
import static org.mockito.Mockito.verify;

import java.util.UUID;
import org.junit.jupiter.api.Test;
import tools.jackson.databind.json.JsonMapper;
import vn.hsr.ticket.identity.account.api.AccountErasureApi;

class PiiErasedListenerTest {

    private final AccountErasureApi erasure = mock(AccountErasureApi.class);
    private final PiiErasedListener listener = new PiiErasedListener(erasure, JsonMapper.builder().build());

    @Test
    void co_user_ref_thi_xoa_tai_khoan() {
        UUID userId = UUID.randomUUID();

        listener.onMessage("{\"eventId\":\"e1\",\"passengerId\":\"p1\",\"userRef\":\"" + userId + "\"}");

        verify(erasure).erase(userId);
    }

    @Test
    void hanh_khach_khong_co_tai_khoan_thi_bo_qua() {
        listener.onMessage("{\"eventId\":\"e1\",\"passengerId\":\"p1\",\"userRef\":null}");
        listener.onMessage("{\"eventId\":\"e2\",\"passengerId\":\"p2\"}");

        verify(erasure, never()).erase(any());
    }

    @Test
    void message_sai_dinh_dang_nem_illegal_argument_de_vao_dlt_ngay() {
        assertThatThrownBy(() -> listener.onMessage("khong-phai-json")).isInstanceOf(IllegalArgumentException.class);
        assertThatThrownBy(() -> listener.onMessage("{\"userRef\":\"abc\"}"))
                .isInstanceOf(IllegalArgumentException.class);
        verify(erasure, never()).erase(any());
    }
}
