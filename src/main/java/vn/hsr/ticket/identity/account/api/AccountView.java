package vn.hsr.ticket.identity.account.api;

import java.util.UUID;

public record AccountView(UUID id, int tenantId, String status) {

    public boolean active() {
        return "ACTIVE".equals(status);
    }
}
