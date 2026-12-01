package com.vsp.identity.staffbroker.api;

import java.util.UUID;
import com.vsp.identity.token.api.TokenPair;

/**
 * Đăng nhập nhân viên bằng mã NV + mật khẩu, song song SSO. Chỉ chạy khi policy realm nhân viên bật
 * {@code password.enabled}; tắt thì {@code IDN-4031}.
 */
public interface StaffPasswordAuthApi {

    /**
     * Sai mã, sai mật khẩu hay chưa có mật khẩu đều {@code IDN-4011}. Trạng thái tài khoản chỉ lộ sau khi mật khẩu
     * đúng ({@code IDN-4231}).
     */
    TokenPair login(StaffPasswordLoginCommand command);

    /**
     * Xác thực lại (step-up) bằng mật khẩu cho phiên nhân viên đang đăng nhập: đẩy {@code auth_time} của chính phiên
     * đó, không mở phiên mới. Sai mật khẩu {@code IDN-4014}.
     */
    TokenPair stepUp(UUID sessionId, UUID userId, String password);
}
