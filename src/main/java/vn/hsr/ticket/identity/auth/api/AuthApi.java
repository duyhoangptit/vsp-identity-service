package vn.hsr.ticket.identity.auth.api;

import java.time.Instant;
import java.util.UUID;
import vn.hsr.ticket.identity.mfa.api.OtpIssued;
import vn.hsr.ticket.identity.token.api.TokenPair;

/** Use case xác thực dành cho controller (customer realm). */
public interface AuthApi {

    OtpIssued requestLoginOtp(RequestOtpCommand command);

    /** Đăng ký tài khoản mới; ném IDENTIFIER_EXISTS nếu SĐT đã có tài khoản. */
    AuthResult register(RegisterCommand command);

    /** Đăng nhập tài khoản có sẵn; ném ACCOUNT_NOT_REGISTERED nếu SĐT chưa đăng ký. */
    AuthResult loginWithOtp(OtpLoginCommand command);

    /**
     * Đăng nhập bằng SĐT và mật khẩu. Sai thông tin (kể cả SĐT lạ) đều trả INVALID_CREDENTIALS; sai 5 lần thì
     * ACCOUNT_LOCKED 15 phút.
     */
    AuthResult loginWithPassword(PasswordLoginCommand command);

    /**
     * Hoàn tất đăng nhập mật khẩu cần MFA: kiểm OTP gửi tới SĐT, dùng một lần. Cấp phiên với {@code amr=[pwd, otp]},
     * {@code acr=2}.
     */
    AuthResult verifyMfa(VerifyMfaCommand command);

    /**
     * Quên mật khẩu: gửi OTP tới SĐT nếu có tài khoản. Phản hồi giống hệt dù SĐT có tài khoản hay không (không lộ
     * SĐT nào đã đăng ký).
     */
    OtpIssued requestPasswordReset(ForgotPasswordCommand command);

    /** Đặt lại mật khẩu bằng OTP, gỡ khoá đăng nhập, thu hồi mọi phiên. */
    void resetPassword(ResetPasswordCommand command);

    /** Đặt hoặc đổi mật khẩu, rồi thu hồi mọi phiên (người dùng đăng nhập lại). */
    void changePassword(ChangePasswordCommand command);

    TokenPair refresh(String refreshToken);

    /**
     * Đăng xuất phiên hiện tại: thu hồi phiên và refresh token. Ném REFRESH_TOKEN_INVALID nếu refresh token không
     * thuộc phiên {@code sessionId}.
     */
    void logout(UUID sessionId, String refreshToken);

    /** Đăng xuất mọi nơi: thu hồi mọi phiên và đặt mốc thu hồi theo người dùng (kể cả access token đang dùng). */
    void logoutAll(UUID userId);

    /** Thời điểm hệ thống, để controller trả về mà không tự đọc đồng hồ. */
    Instant now();
}
