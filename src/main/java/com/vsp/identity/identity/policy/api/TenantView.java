package com.vsp.identity.policy.api;

public record TenantView(int id, String code, String realmType, String issuer) {
}
