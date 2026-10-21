package vn.hsr.ticket.identity.token.domain;

/** Ký JWT ES256 bằng khoá active của tenant (kid trong header). Cài đặt Nimbus. */
public interface AccessTokenIssuerPort {

    String issue(String tenantCode, AccessClaims claims);
}
