package vn.hsr.ticket.identity.rbac.api;

import java.util.List;
import java.util.Set;

public record RoleView(String code, boolean sensitive, List<String> requiredScopeKeys, Set<String> permissions,
                   String application) {
}
