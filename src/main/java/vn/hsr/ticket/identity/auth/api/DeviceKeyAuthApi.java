package vn.hsr.ticket.identity.auth.api;

import vn.hsr.ticket.identity.device.api.BoundDevice;
import vn.hsr.ticket.identity.device.api.DeviceChallengeView;

/**
 * Gắn khoá thiết bị và đăng nhập bằng khoá (FaceID, vân tay; CLAUDE.md mục 7.3). Gắn khoá chỉ cho phiên khách đầy đủ
 * ({@code scope} null), đã qua OTP và xác thực trong 10 phút gần nhất.
 */
public interface DeviceKeyAuthApi {

    /**
     * @throws vn.hsr.ticket.identity.shared.kernel.DomainException FORBIDDEN nếu phiên hạn chế, không phải realm khách
     *         hoặc {@code amr} không có {@code otp}; REAUTH_REQUIRED nếu {@code auth_time} quá 10 phút
     */
    DeviceChallengeView registrationChallenge(DeviceKeyBindCommand.Caller caller);

    /** Điều kiện như {@link #registrationChallenge}, rồi lỗi của {@code DeviceApi.bindKey}. */
    BoundDevice bind(DeviceKeyBindCommand command);

    /** @throws vn.hsr.ticket.identity.shared.kernel.DomainException RATE_LIMITED theo IP */
    DeviceChallengeView loginChallenge(String credentialId, String ipAddress);

    /**
     * Đăng nhập: {@code amr=[devkey]}, {@code acr=2}, phiên khách 30 ngày gắn với thiết bị, không cấp device trust token.
     *
     * @throws vn.hsr.ticket.identity.shared.kernel.DomainException RATE_LIMITED, CHALLENGE_EXPIRED,
     *         INVALID_CREDENTIALS, ACCOUNT_LOCKED (chỉ sau khi chữ ký đúng)
     */
    AuthResult login(DeviceKeyLoginCommand command);
}
