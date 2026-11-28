package vn.hsr.ticket.identity.rbac.api;

import java.util.List;
import java.util.Set;

/** Nội dung sửa được của vai trò (tạo hoặc thay toàn bộ khi sửa). */
public record RoleDraft(String nameVi, boolean sensitive, List<String> requiredScopeKeys, Set<String> permissions) {

    public RoleDraft {
        requiredScopeKeys = requiredScopeKeys == null ? List.of() : List.copyOf(requiredScopeKeys);
        permissions = permissions == null ? Set.of() : Set.copyOf(permissions);
    }
}
