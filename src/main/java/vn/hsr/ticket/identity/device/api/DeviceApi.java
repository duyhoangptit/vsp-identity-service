package vn.hsr.ticket.identity.device.api;

import java.util.List;
import java.util.UUID;

/** API công khai của module device: khoá gắn thiết bị (mobile, mở bằng FaceID hoặc vân tay). */
public interface DeviceApi {

    /** Challenge đăng ký (2 phút, dùng một lần) gắn với người dùng và phiên đang gọi. */
    DeviceChallengeView issueRegistrationChallenge(UUID userId, UUID sessionId);

    /**
     * Gắn khoá: tiêu thụ challenge, kiểm chữ ký rồi lưu thiết bị và khoá, phát {@code identity.device.bound.v1}.
     * Cùng thiết bị thì thay khoá cũ; vượt số thiết bị tối đa thì thu hồi thiết bị dùng lâu nhất.
     *
     * @throws vn.hsr.ticket.identity.shared.kernel.DomainException CHALLENGE_EXPIRED nếu challenge lạ, đã dùng, hết
     *         hạn hoặc của người dùng/phiên khác; VALIDATION_FAILED nếu khoá không phải P-256, chữ ký sai hoặc dữ
     *         liệu hỏng
     */
    BoundDevice bindKey(BindDeviceKeyCommand command);

    /**
     * Challenge đăng nhập (2 phút, dùng một lần) gắn với {@code credentialId}. Luôn cấp, kể cả khi id lạ, để không lộ
     * khoá nào tồn tại.
     */
    DeviceChallengeView issueLoginChallenge(String credentialId);

    /**
     * Tiêu thụ challenge rồi kiểm chữ ký {@code LOGIN}. Thành công thì cập nhật lần dùng của khoá và thiết bị.
     *
     * @throws vn.hsr.ticket.identity.shared.kernel.DomainException CHALLENGE_EXPIRED nếu challenge lạ, đã dùng, hết
     *         hạn hoặc không phải challenge đăng nhập; INVALID_CREDENTIALS nếu {@code credentialId} khác challenge,
     *         khoá hoặc thiết bị không ACTIVE, hoặc chữ ký sai
     */
    DeviceKeyLogin verifyLogin(String challengeId, String credentialId, String signature);

    /** Thiết bị ACTIVE của người dùng, dùng gần nhất trước. */
    List<DeviceView> listActive(UUID userId);

    /**
     * Gỡ thiết bị: thiết bị và khoá chuyển REVOKED, phiên mở bằng thiết bị bị thu hồi. Thiết bị đã gỡ thì không làm gì.
     *
     * @throws vn.hsr.ticket.identity.shared.kernel.DomainException NOT_FOUND nếu không có hoặc của người khác
     */
    void revoke(UUID userId, UUID deviceId);

    /** Xoá thật mọi thiết bị và khoá (NĐ13). Không thu hồi phiên. Gọi trong transaction của bên gọi. Idempotent. */
    void deleteAll(UUID userId);
}
