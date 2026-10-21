package vn.hsr.ticket.identity.mfa.domain;

import java.time.Instant;

/** Trạng thái một OTP đang chờ xác thực. Chỉ lưu HMAC của mã, không lưu mã. */
public record OtpRecord(byte[] codeHash, Instant issuedAt, Instant expiresAt) {
}
