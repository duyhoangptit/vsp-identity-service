package vn.hsr.ticket.identity.session.domain;

/** Chính sách phiên của realm chứa phiên. */
public interface SessionPolicyPort {

    SessionPolicy forTenant(int tenantId);
}
