package vn.hsr.ticket.identity.rbac.api;

import java.util.Map;
import java.util.UUID;

public record AssignRoleCommand(String tenantCode, UUID userId, String roleCode, Map<String, Object> scope,
                                UUID requestedBy) {
}
