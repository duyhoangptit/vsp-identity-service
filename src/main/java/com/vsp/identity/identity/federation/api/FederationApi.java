package com.vsp.identity.federation.api;

import java.util.List;
import java.util.Optional;
import java.util.UUID;

/** Liên kết tài khoản với IdP ngoài và cấu hình IdP theo realm. */
public interface FederationApi {

    Optional<IdpConfigView> idpConfig(String tenantCode, String providerCode);

    /** Cấu hình OIDC đang bật của đối tác {@code channelCode} (dòng {@code PARTNER_OIDC}). */
    Optional<IdpConfigView> partnerIdpConfig(String tenantCode, String channelCode);

    Optional<UUID> findUser(String tenantCode, String providerCode, String issuer, String subject);

    /** Liên kết {@code subject} của IdP với tài khoản. Gọi trong transaction của use case. */
    void link(String tenantCode, UUID userId, String providerCode, String issuer, String subject);

    void recordLogin(String tenantCode, String providerCode, String issuer, String subject);

    /** Gỡ mọi liên kết IdP của người dùng (xoá dữ liệu theo NĐ13). Idempotent. Gọi trong transaction của use case. */
    void unlinkAll(UUID userId);

    /** Mã provider (GOOGLE, APPLE, PARTNER_OIDC, ...) mà tài khoản đã liên kết, không trùng, sắp xếp. */
    List<String> providersOf(UUID userId);

    /** Tài khoản đã gắn với một danh tính của IdP {@code providerCode} chưa. */
    boolean isLinked(UUID userId, String providerCode);

    /** Mọi liên kết của realm với IdP {@code providerCode} (đối chiếu danh sách nhân viên với authentik). */
    List<FederatedLinkView> listLinks(String tenantCode, String providerCode);
}
