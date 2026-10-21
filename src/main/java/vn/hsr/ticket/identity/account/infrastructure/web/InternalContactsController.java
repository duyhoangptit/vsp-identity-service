package vn.hsr.ticket.identity.account.infrastructure.web;

import java.time.Duration;
import java.util.UUID;
import org.springframework.beans.factory.annotation.Value;
import org.springframework.http.CacheControl;
import org.springframework.http.ResponseEntity;
import org.springframework.security.core.Authentication;
import org.springframework.web.bind.annotation.GetMapping;
import org.springframework.web.bind.annotation.PathVariable;
import org.springframework.web.bind.annotation.RequestMapping;
import org.springframework.web.bind.annotation.RestController;
import vn.hsr.ticket.identity.account.api.AccountApi;
import vn.hsr.ticket.identity.shared.kernel.DomainException;
import vn.hsr.ticket.identity.shared.kernel.IdentityError;
import vn.hsr.ticket.identity.shared.port.RateLimiterPort;

/**
 * Passenger lấy SĐT và email một lần sau {@code identity.user.registered.v1} (CLAUDE.md mục 2.3, 8.3). Người gọi được
 * xác thực bằng chứng chỉ client (mTLS) ở {@code IdentitySecurityConfig}; ở đây giới hạn tốc độ theo từng service để
 * một service bị chiếm không rút PII hàng loạt (mục 10.5).
 */
@RestController
@RequestMapping("/internal/v1/users")
public class InternalContactsController {

    private final AccountApi accounts;
    private final RateLimiterPort limiter;
    private final int perMinute;

    public InternalContactsController(AccountApi accounts, RateLimiterPort limiter,
                                      @Value("${identity.internal.contacts-rate-per-minute:600}") int perMinute) {
        this.accounts = accounts;
        this.limiter = limiter;
        this.perMinute = perMinute;
    }

    @GetMapping("/{id}/contacts")
    public ResponseEntity<ContactsResponse> contacts(@PathVariable("id") UUID id, Authentication caller) {
        if (!limiter.tryAcquire("internal:contacts:" + caller.getName(), perMinute, Duration.ofMinutes(1))) {
            throw new DomainException(IdentityError.RATE_LIMITED, null, 60L);
        }
        var view = accounts.contactsOf(id, caller.getName());
        return ResponseEntity.ok().cacheControl(CacheControl.noStore())
                .body(new ContactsResponse(view.userId(), view.phone(), view.email()));
    }

    public record ContactsResponse(UUID userId, String phone, String email) {

        @Override
        public String toString() {
            return "ContactsResponse[userId=" + userId + "]";
        }
    }
}
