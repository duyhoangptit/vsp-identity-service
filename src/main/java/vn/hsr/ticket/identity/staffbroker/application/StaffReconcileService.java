package vn.hsr.ticket.identity.staffbroker.application;

import java.util.HashSet;
import java.util.LinkedHashSet;
import java.util.List;
import java.util.Set;
import java.util.UUID;
import vn.hsr.ticket.identity.account.api.AccountApi;
import vn.hsr.ticket.identity.account.api.AccountView;
import vn.hsr.ticket.identity.federation.api.FederatedLinkView;
import vn.hsr.ticket.identity.federation.api.FederationApi;
import vn.hsr.ticket.identity.federation.api.IdpConfigView;
import vn.hsr.ticket.identity.shared.kernel.DomainException;
import vn.hsr.ticket.identity.shared.kernel.IdentityError;
import vn.hsr.ticket.identity.staffbroker.api.StaffReconcileApi;
import vn.hsr.ticket.identity.staffbroker.domain.IdpUserDirectoryPort;
import vn.hsr.ticket.identity.staffbroker.domain.IdpUserDirectoryPort.IdpUser;

/**
 * Đối chiếu nhân viên với authentik (CLAUDE.md mục 3.4, 7.4). Tài khoản còn ít nhất một liên kết authentik trỏ tới
 * người dùng đang hoạt động thì giữ; còn lại (authentik khoá hoặc xoá) thì vô hiệu như admin vô hiệu (thu hồi mọi
 * phiên, phát {@code identity.user.disabled.v1} với người vô hiệu {@code null}). Muốn dùng lại thì admin kích hoạt lại
 * sau khi authentik mở khoá. Tài khoản tạo trước chưa SSO (chưa có liên kết) không bị xét.
 */
public class StaffReconcileService implements StaffReconcileApi {

    /** {@code user_account.disabled_reason} khi authentik không còn người dùng đang hoạt động. */
    public static final String IDP_DEACTIVATED_REASON = "IDP_DEACTIVATED";

    private final String staffTenant;
    private final FederationApi federation;
    private final AccountApi accounts;
    private final IdpUserDirectoryPort directory;
    private final int maxDisablePerRun;

    /**
     * @param maxDisablePerRun cần vô hiệu nhiều hơn mức này trong một lượt thì dừng không vô hiệu ai (nghi cấu hình
     *                         sai: sai trường subject, sai instance authentik), chờ người kiểm tra
     */
    public StaffReconcileService(String staffTenant, FederationApi federation, AccountApi accounts,
                                 IdpUserDirectoryPort directory, int maxDisablePerRun) {
        this.staffTenant = staffTenant;
        this.federation = federation;
        this.accounts = accounts;
        this.directory = directory;
        this.maxDisablePerRun = maxDisablePerRun;
    }

    @Override
    public StaffReconcileResult reconcile() {
        IdpConfigView idp = federation.idpConfig(staffTenant, StaffBrokerService.PROVIDER)
                .orElseThrow(() -> new DomainException(IdentityError.DEPENDENCY_UNAVAILABLE,
                        "Chưa cấu hình IdP nhân viên"));
        List<IdpUser> users = directory.listUsers(idp.issuerUrl());
        List<FederatedLinkView> links = federation.listLinks(staffTenant, StaffBrokerService.PROVIDER);
        Set<UUID> linkedUsers = new LinkedHashSet<>();
        links.forEach(l -> linkedUsers.add(l.userId()));
        if (users.isEmpty()) {
            return new StaffReconcileResult(linkedUsers.size(), 0, 0, "IdP trả danh sách người dùng rỗng");
        }

        Set<String> activeSubjects = new HashSet<>();
        users.stream().filter(IdpUser::active).forEach(u -> activeSubjects.add(u.subject()));
        Set<UUID> keep = new HashSet<>();
        links.stream().filter(l -> activeSubjects.contains(l.subject())).forEach(l -> keep.add(l.userId()));

        List<UUID> toDisable = linkedUsers.stream().filter(u -> !keep.contains(u))
                .filter(u -> accounts.findById(u).map(AccountView::active).orElse(false))
                .toList();
        if (toDisable.size() > maxDisablePerRun) {
            return new StaffReconcileResult(linkedUsers.size(), 0, 0, "Cần vô hiệu " + toDisable.size()
                    + " tài khoản, vượt ngưỡng " + maxDisablePerRun + " mỗi lượt");
        }
        int disabled = 0;
        int failed = 0;
        for (UUID userId : toDisable) {
            try {
                accounts.disable(userId, IDP_DEACTIVATED_REASON, null);
                disabled++;
            } catch (RuntimeException e) {
                failed++;
            }
        }
        return new StaffReconcileResult(linkedUsers.size(), disabled, failed, null);
    }
}
