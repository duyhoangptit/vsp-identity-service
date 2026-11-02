package vn.hsr.ticket.identity.policy.api;

/** Policy hiện hành theo tenant (CLAUDE.md mục 6). Cache ngắn nên đổi policy có hiệu lực không cần khởi động lại. */
public interface PolicyApi {

    /** @throws vn.hsr.ticket.identity.shared.kernel.DomainException NOT_FOUND khi tenant không tồn tại hoặc không hoạt động. */
    TenantPolicy forTenant(int tenantId);

    /** @throws vn.hsr.ticket.identity.shared.kernel.DomainException NOT_FOUND khi tenant không tồn tại hoặc không hoạt động. */
    TenantPolicy forTenantCode(String tenantCode);
}
