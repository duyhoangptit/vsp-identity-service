package vn.hsr.ticket.identity.rbac;

import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.assertThatThrownBy;

import java.time.Instant;
import java.util.Map;
import java.util.UUID;
import org.junit.jupiter.api.Test;
import vn.hsr.ticket.identity.rbac.domain.RoleAssignmentRequest;
import vn.hsr.ticket.identity.shared.kernel.DomainException;

class RoleAssignmentRequestTest {

    private final UUID user = UUID.randomUUID();
    private final UUID requester = UUID.randomUUID();
    private final Instant now = Instant.parse("2026-10-19T00:00:00Z");

    private RoleAssignmentRequest request() {
        return new RoleAssignmentRequest(UUID.randomUUID(), user, 1, requester, Map.of("branchId", "HNI"), now);
    }

    @Test
    void bon_mat_nguoi_duyet_khong_duoc_trung_nguoi_yeu_cau() {
        assertThatThrownBy(() -> request().approve(requester, now)).isInstanceOf(DomainException.class);
    }

    @Test
    void bon_mat_nguoi_duyet_khong_duoc_la_nguoi_duoc_gan() {
        assertThatThrownBy(() -> request().approve(user, now)).isInstanceOf(DomainException.class);
    }

    @Test
    void nguoi_thu_ba_duyet_duoc_va_chi_duyet_mot_lan() {
        var r = request();
        r.approve(UUID.randomUUID(), now);
        assertThat(r.status()).isEqualTo(RoleAssignmentRequest.Status.APPROVED);
        assertThatThrownBy(() -> r.approve(UUID.randomUUID(), now)).isInstanceOf(DomainException.class);
    }
}
