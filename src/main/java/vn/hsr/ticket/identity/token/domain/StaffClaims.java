package vn.hsr.ticket.identity.token.domain;

import java.util.List;
import java.util.Map;

/**
 * Claim chỉ có trong token nhân viên (CLAUDE.md mục 5.1): {@code roles}, {@code perms} và phạm vi ABAC gộp
 * {@code attrs} (vd {@code branchIds}, {@code counterIds}, {@code routeIds}) để gateway đặt {@code X-Branch-Id}.
 */
public record StaffClaims(List<String> roles, List<String> perms, Map<String, List<String>> attrs) {

    public StaffClaims {
        roles = List.copyOf(roles);
        perms = List.copyOf(perms);
        attrs = Map.copyOf(attrs);
    }
}
