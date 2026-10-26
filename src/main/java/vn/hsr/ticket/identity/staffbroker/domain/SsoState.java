package vn.hsr.ticket.identity.staffbroker.domain;

import java.time.Instant;
import java.util.UUID;

/**
 * Trạng thái một lần đăng nhập SSO đang chờ callback. Với step-up, {@code stepUpSessionId}/{@code stepUpUserId} là phiên
 * và người cần xác thực lại, {@code startedAt} là lúc bắt đầu (IdP phải xác thực sau mốc này); đăng nhập thường thì
 * ba trường đó null.
 */
public record SsoState(String nonce, String codeVerifier, String channel, UUID stepUpSessionId, UUID stepUpUserId,
                       Instant startedAt) {

    public SsoState(String nonce, String codeVerifier, String channel) {
        this(nonce, codeVerifier, channel, null, null, null);
    }

    public boolean stepUp() {
        return stepUpSessionId != null;
    }
}
