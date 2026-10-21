package vn.hsr.ticket.identity.policy.domain;

import java.util.Objects;

/** Realm/tenant: mỗi realm có issuer, khoá ký và chính sách riêng. */
public record Tenant(int id, String code, RealmType realmType, String issuer, boolean active) {

    public Tenant {
        Objects.requireNonNull(code);
        Objects.requireNonNull(realmType);
        Objects.requireNonNull(issuer);
    }
}
