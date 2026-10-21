package vn.hsr.ticket.identity.staffbroker.domain;

import java.util.List;
import java.util.Set;

public interface GroupRoleMappingRepository {

    /**
     * Mã vai trò được tự cấp cho các group: chỉ vai trò không nhạy cảm và không cần phạm vi
     * ({@code is_auto_grant}). Vai trò nhạy cảm hay cần scope không bao giờ tự cấp.
     */
    Set<String> autoGrantRoleCodes(int tenantId, List<String> groups);
}
