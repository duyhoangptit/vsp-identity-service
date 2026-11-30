package com.vsp.identity.account.domain;

/** Một mục đích xử lý dữ liệu cần đồng ý, theo danh mục của customer-service (nguồn duy nhất). */
public record ConsentPurpose(String code, boolean required, String policyVersion) {
}
