package vn.hsr.ticket.identity.rbac.api;

import java.util.List;
import java.util.Map;
import java.util.Set;

/** {@code permissionDescriptions}: mô tả tiếng Việt của từng mã trong {@code permissions} (null nếu chưa có). */
public record RoleView(String code, boolean sensitive, List<String> requiredScopeKeys, Set<String> permissions,
                       String application, String nameVi, Map<String, String> permissionDescriptions) {

    public RoleView(String code, boolean sensitive, List<String> requiredScopeKeys, Set<String> permissions,
                    String application) {
        this(code, sensitive, requiredScopeKeys, permissions, application, code, Map.of());
    }
}
