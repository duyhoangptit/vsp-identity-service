package vn.hsr.ticket.identity.policy.api;

/** API công khai của module policy cho các module khác. */
public interface TenantApi {

    /** @throws vn.hsr.ticket.identity.shared.kernel.DomainException NOT_FOUND khi tenant không tồn tại hoặc không hoạt động. */
    TenantView requireByCode(String code);

    TenantView requireById(int id);

    /** Mọi tenant đang hoạt động (đọc thẳng DB, không cache), cho job chạy theo realm. */
    java.util.List<TenantView> listActive();
}
