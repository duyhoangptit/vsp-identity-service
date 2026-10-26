package vn.hsr.ticket.identity.auth.domain;

import java.time.Duration;
import java.util.Optional;

/** Trạng thái ngắn hạn của đăng nhập từ webview đối tác (chỉ lưu băm của state và vé). */
public interface PartnerFlowStorePort {

    /** Lượt đăng nhập đang chờ đối tác trả code. */
    record PartnerState(String nonce, String codeVerifier, String channel) {
    }

    /** Danh tính đối tác đã xác minh, SĐT chưa có tài khoản: chờ người dùng đồng ý điều khoản để đăng ký. */
    record PartnerIdentity(String channel, String issuer, String subject, String phone) {

        @Override
        public String toString() {
            return "PartnerIdentity[channel=" + channel + "]";
        }
    }

    void putState(String state, PartnerState value, Duration ttl);

    /** Đọc và xoá nguyên tử. */
    Optional<PartnerState> takeState(String state);

    void putTicket(String ticket, PartnerIdentity identity, Duration ttl);

    /** Đọc và xoá nguyên tử. */
    Optional<PartnerIdentity> takeTicket(String ticket);
}
