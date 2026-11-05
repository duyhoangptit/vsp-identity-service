package vn.hsr.ticket.identity.flow;

import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.assertThatThrownBy;

import java.time.Instant;
import java.util.List;
import java.util.Map;
import java.util.Set;
import java.util.UUID;
import org.junit.jupiter.api.Test;
import vn.hsr.ticket.identity.rbac.api.AppAccessApi.Action;
import vn.hsr.ticket.identity.rbac.api.AssignRoleCommand;
import vn.hsr.ticket.identity.rbac.domain.AssignmentStatus;
import vn.hsr.ticket.identity.rbac.domain.GrantSource;
import vn.hsr.ticket.identity.rbac.domain.Role;
import vn.hsr.ticket.identity.rbac.domain.UserRole;
import vn.hsr.ticket.identity.shared.kernel.DomainException;
import vn.hsr.ticket.identity.shared.kernel.IdentityError;
import vn.hsr.ticket.identity.support.Wiring;

/**
 * Cấp quyền theo application qua APP_ACCESS_MANAGER (spec 5.2), chạy RbacService + AppAccessService thật trên kho
 * trong bộ nhớ, theo đúng thứ tự controller admin gọi: kiểm AppAccessApi rồi mới gọi RbacApi.
 */
class AppAccessFlowTest {

    private static final String STAFF = "STAFF";
    private static final int STAFF_TENANT = 2;
    private static final Role APP_ACCESS_MANAGER = new Role(1, STAFF_TENANT, "APP_ACCESS_MANAGER", true,
            List.of("applications"),
            Set.of("identity.app_access.grant", "identity.app_access.approve", "identity.staff.view"), "identity");
    private static final Role NOTIFICATION_ADMIN = new Role(2, STAFF_TENANT, "NOTIFICATION_ADMIN", true, List.of(),
            Set.of("notification.channel.manage", "notification.message.view"), "notification");

    private final Wiring w = new Wiring();
    private final UUID managerA;
    private final UUID userB;
    private final UUID managerC;

    AppAccessFlowTest() {
        w.roleRepository.add(APP_ACCESS_MANAGER).add(NOTIFICATION_ADMIN);
        managerA = staff();
        userB = staff();
        managerC = staff();
        // Người quản trị đầu tiên gán bằng SQL (CLAUDE.md A.5): ghi thẳng vai trò ACTIVE.
        for (UUID manager : List.of(managerA, managerC)) {
            w.rbacRepository.save(new UserRole(manager, APP_ACCESS_MANAGER.id(),
                    Map.of("applications", List.of("notification")), AssignmentStatus.ACTIVE, null, null,
                    GrantSource.ADMIN, Instant.EPOCH));
        }
    }

    private UUID staff() {
        return w.accounts.createFederatedAccount(STAFF).id();
    }

    private static void forbidden(Runnable call) {
        assertThatThrownBy(call::run).isInstanceOfSatisfying(DomainException.class,
                e -> assertThat(e.error()).isEqualTo(IdentityError.FORBIDDEN));
    }

    @Test
    void quan_ly_app_cap_role_trong_pham_vi_nguoi_khac_duyet_khong_cap_duoc_role_identity() {
        // A gán NOTIFICATION_ADMIN (nhạy cảm) cho B: thành yêu cầu chờ duyệt.
        w.appAccess.requireForRole(managerA, STAFF, "NOTIFICATION_ADMIN", userB, Action.GRANT);
        var outcome = w.rbac.assign(new AssignRoleCommand(STAFF, userB, "NOTIFICATION_ADMIN", Map.of(), managerA));
        assertThat(outcome.active()).isFalse();
        UUID requestId = outcome.pendingRequestId();
        assertThat(w.rbac.pendingRequests(STAFF)).singleElement()
                .satisfies(q -> assertThat(q.application()).isEqualTo("notification"));

        // A không tự duyệt yêu cầu của mình (bốn mắt).
        forbidden(() -> w.appAccess.requireForRequest(managerA, requestId, Action.APPROVE));
        assertThat(w.rbac.pendingRequests(STAFF)).hasSize(1);

        // C cùng phạm vi duyệt: B chưa có phiên MFA nên vào PENDING_MFA (có phiên MFA thì ACTIVE).
        w.appAccess.requireForRequest(managerC, requestId, Action.APPROVE);
        w.rbac.approve(requestId, managerC);
        assertThat(w.rbacRepository.find(userB, NOTIFICATION_ADMIN.id())).get()
                .extracting(UserRole::status).isIn(AssignmentStatus.PENDING_MFA, AssignmentStatus.ACTIVE);
        assertThat(w.rbac.pendingRequests(STAFF)).isEmpty();

        // Vai trò của app identity chỉ cấp qua quyền toàn cục: A không cấp được APP_ACCESS_MANAGER.
        forbidden(() -> w.appAccess.requireForRole(managerA, STAFF, "APP_ACCESS_MANAGER", userB, Action.GRANT));
    }
}
