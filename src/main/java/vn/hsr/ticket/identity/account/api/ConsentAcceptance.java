package vn.hsr.ticket.identity.account.api;

import java.time.Instant;

/** Một đồng ý người dùng đã chấp nhận lúc đăng ký. Identity chỉ chuyển chứng cứ, sổ cái consent là của passenger. */
public record ConsentAcceptance(String purposeCode, String policyVersion, Instant acceptedAt) {
}
