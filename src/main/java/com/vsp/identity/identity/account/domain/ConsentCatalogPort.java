package com.vsp.identity.account.domain;

import java.util.List;

/**
 * Danh mục consent đang hoạt động. customer-service (BC-08) là chủ danh mục; Identity chỉ đọc.
 * Ném DomainException DEPENDENCY_UNAVAILABLE khi không lấy được danh mục (fail-closed).
 */
public interface ConsentCatalogPort {

    List<ConsentPurpose> activePurposes();
}
