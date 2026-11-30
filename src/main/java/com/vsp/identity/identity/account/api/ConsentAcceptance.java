package com.vsp.identity.account.api;

import java.time.Instant;

/** Một đồng ý người dùng đã chấp nhận lúc đăng ký. Identity chỉ chuyển chứng cứ, sổ cái consent là của customer-service. */
public record ConsentAcceptance(String purposeCode, String policyVersion, Instant acceptedAt) {
}
