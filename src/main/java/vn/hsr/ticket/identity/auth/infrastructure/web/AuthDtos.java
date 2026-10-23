package vn.hsr.ticket.identity.auth.infrastructure.web;

import jakarta.validation.Valid;
import jakarta.validation.constraints.NotBlank;
import jakarta.validation.constraints.NotNull;
import jakarta.validation.constraints.Size;
import java.time.Instant;
import java.util.List;
import vn.hsr.ticket.identity.account.api.ConsentAcceptance;

/** DTO của REST API xác thực khách. Tách khỏi command của tầng application. */
public final class AuthDtos {

    private AuthDtos() {
    }

    public record RequestOtpBody(@NotBlank String phone) {
    }

    public record OtpIssuedResponse(Instant expiresAt, int resendAfterSeconds) {
    }

    public record OtpLoginBody(@NotBlank String phone, @NotBlank String otp, @NotBlank String channel,
                               String deviceRef) {
    }

    /** Gửi đúng một trong {@code otp} hoặc {@code registrationTicket}. */
    public record RegisterBody(@NotBlank String phone, String otp, String registrationTicket,
                               @NotBlank String channel, String deviceRef,
                               @NotNull @Size(max = 20) @Valid List<ConsentAcceptance> consents,
                               @Size(max = 128) String password) {

        @Override
        public String toString() {
            return "RegisterBody[channel=" + channel + "]";
        }
    }

    /** {@code deviceTrustToken}: token nhận ở lần đăng nhập có OTP trước đó trên thiết bị này; thiếu hoặc sai thì cần MFA. */
    public record PasswordLoginBody(@NotBlank String phone, @NotBlank @Size(max = 128) String password,
                                    @NotBlank String channel, String deviceRef,
                                    @Size(max = 128) String deviceTrustToken) {

        @Override
        public String toString() {
            return "PasswordLoginBody[channel=" + channel + "]";
        }
    }

    public record ChangePasswordBody(@Size(max = 128) String currentPassword, String otp,
                                     @NotBlank @Size(max = 128) String newPassword) {

        @Override
        public String toString() {
            return "ChangePasswordBody[]";
        }
    }

    public record MfaVerifyBody(@NotBlank String mfaToken, @NotBlank String otp) {

        @Override
        public String toString() {
            return "MfaVerifyBody[]";
        }
    }

    public record ForgotPasswordBody(@NotBlank String phone) {
    }

    public record ResetPasswordBody(@NotBlank String phone, @NotBlank String otp,
                                    @NotBlank @Size(max = 128) String newPassword) {

        @Override
        public String toString() {
            return "ResetPasswordBody[]";
        }
    }

    /** Phản hồi 202: đăng nhập cần thêm OTP, gửi {@code mfaToken} + mã tới {@code /auth/mfa/verify}. */
    public record MfaRequiredResponse(boolean mfaRequired, String mfaToken, List<String> methods, Instant expiresAt) {
    }

    public record RefreshBody(@NotBlank String refreshToken) {
    }

    public record LogoutBody(@NotBlank String refreshToken) {
    }
}
