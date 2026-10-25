package vn.hsr.ticket.identity.token;

import static org.assertj.core.api.Assertions.assertThat;

import java.time.Duration;
import java.util.List;
import java.util.Map;
import java.util.UUID;
import org.junit.jupiter.api.Test;
import vn.hsr.ticket.identity.session.api.OpenSessionCommand;
import vn.hsr.ticket.identity.token.domain.StaffClaims;
import vn.hsr.ticket.identity.support.Wiring;

class StaffTokenClaimsTest {

    private final Wiring w = new Wiring();
    private final UUID staffUser = UUID.randomUUID();

    private vn.hsr.ticket.identity.session.api.SessionView open(int tenantId, UUID userId) {
        return w.sessions.open(new OpenSessionCommand(userId, tenantId, tenantId == 2 ? "BO" : "APP", "dev-1",
                List.of("fed", "mfa"), 2, Duration.ofHours(8)));
    }

    @Test
    void token_nhan_vien_mang_vai_tro_quyen_va_pham_vi_hien_hanh() {
        var claims = new StaffClaims(List.of("TICKET_OFFICE_MANAGER"), List.of("booking.view", "refund.request"),
                Map.of("branchIds", List.of("HNI")));
        w.staffClaims.byUser.put(staffUser, claims);

        w.tokens.issue(open(2, staffUser), "2");

        assertThat(w.issuer.last.staff()).isEqualTo(claims);
    }

    @Test
    void refresh_doc_lai_quyen_moi_nhat() {
        w.staffClaims.byUser.put(staffUser, new StaffClaims(List.of("OPS_STAFF"), List.of("trip.view"), Map.of()));
        var pair = w.tokens.issue(open(2, staffUser), "2");
        // Vai trò bị thu hồi sau khi cấp token: lần refresh sau không còn quyền.
        w.staffClaims.byUser.put(staffUser, new StaffClaims(List.of(), List.of(), Map.of()));

        w.tokens.refresh(pair.refreshToken());

        assertThat(w.issuer.last.staff().roles()).isEmpty();
        assertThat(w.issuer.last.staff().perms()).isEmpty();
    }

    @Test
    void token_khach_hang_khong_nhung_quyen_va_khong_hoi_rbac() {
        w.tokens.issue(open(1, UUID.randomUUID()), "1");

        assertThat(w.issuer.last.staff()).isNull();
        assertThat(w.staffClaims.calls).isZero();
    }
}
