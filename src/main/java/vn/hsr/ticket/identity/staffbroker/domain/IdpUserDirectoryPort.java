package vn.hsr.ticket.identity.staffbroker.domain;

import java.util.List;

/** Danh sách người dùng của IdP nhân viên (authentik), để đối chiếu với tài khoản đã gắn SSO. */
public interface IdpUserDirectoryPort {

    /**
     * Mọi người dùng của IdP, mỗi người kèm {@code subject} đúng như claim {@code sub} IdP đặt vào id_token. Lỗi
     * (mạng, xác thực, phản hồi lạ) thì ném lỗi, không bao giờ trả danh sách thiếu.
     *
     * @param issuerUrl {@code idp_config.issuer_url}, dùng suy ra địa chỉ API khi không cấu hình riêng
     */
    List<IdpUser> listUsers(String issuerUrl);

    /** @param active {@code false}: IdP đã khoá người này */
    record IdpUser(String subject, boolean active) {
    }
}
