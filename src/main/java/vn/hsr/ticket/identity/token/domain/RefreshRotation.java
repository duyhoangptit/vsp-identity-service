package vn.hsr.ticket.identity.token.domain;

import java.util.Optional;

/**
 * Kết quả xoay refresh token.
 * OK: token hợp lệ, đã thay bằng token mới. GRACE: token cũ được trình lại trong 10 giây (mạng chập chờn),
 * cho phép cấp token mới từ cùng cha. REUSED: token cũ trình lại ngoài grace, coi là bị đánh cắp. UNKNOWN: không có.
 */
public record RefreshRotation(Outcome outcome, Optional<RefreshData> data) {

    public enum Outcome { OK, GRACE, REUSED, UNKNOWN }
}
