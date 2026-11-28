package vn.hsr.ticket.identity.shared.port;

/**
 * Vai trò có đang được map từ group SSO không ({@code staff_group_role_mapping}, bảng của {@code staffbroker}), để
 * {@code rbac} chặn lưu trữ vai trò còn được group cấp mà không phụ thuộc {@code staffbroker}.
 */
@FunctionalInterface
public interface GroupMappingPort {

    boolean isMapped(int roleId);
}
