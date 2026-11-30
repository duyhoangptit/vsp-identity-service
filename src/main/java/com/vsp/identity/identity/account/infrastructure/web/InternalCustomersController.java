package com.vsp.identity.account.infrastructure.web;

import jakarta.validation.Valid;
import jakarta.validation.constraints.NotBlank;
import jakarta.validation.constraints.NotNull;
import jakarta.validation.constraints.Size;
import java.time.Duration;
import java.util.List;
import java.util.UUID;
import org.springframework.beans.factory.annotation.Value;
import org.springframework.http.CacheControl;
import org.springframework.http.HttpStatus;
import org.springframework.http.ResponseEntity;
import org.springframework.security.core.Authentication;
import org.springframework.web.bind.annotation.GetMapping;
import org.springframework.web.bind.annotation.PathVariable;
import org.springframework.web.bind.annotation.PostMapping;
import org.springframework.web.bind.annotation.RequestBody;
import org.springframework.web.bind.annotation.RequestMapping;
import org.springframework.web.bind.annotation.ResponseStatus;
import org.springframework.web.bind.annotation.RestController;
import com.vsp.identity.account.api.CustomerAdminApi;
import com.vsp.identity.account.api.CustomerAdminApi.CustomerAccountDetail;
import com.vsp.identity.account.api.CustomerAdminApi.CustomerStatus;
import com.vsp.identity.shared.kernel.DomainException;
import com.vsp.identity.shared.kernel.IdentityError;
import com.vsp.identity.shared.port.RateLimiterPort;

/**
 * API nội bộ cho customer-service (spec customer-service mục 10.2): tra cứu, xem, vô hiệu/kích hoạt tài khoản khách.
 * Người gọi xác thực bằng chứng chỉ client (mTLS), CN phải nằm trong {@code identity.internal.customer-admin-callers}
 * ({@code IdentitySecurityConfig}). Tài khoản không phải khách trả 404. Tra theo SĐT giới hạn tốc độ theo CN để một
 * service bị chiếm không dò hàng loạt SĐT.
 */
@RestController
@RequestMapping("/internal/v1/customers")
public class InternalCustomersController {

    private final CustomerAdminApi customers;
    private final RateLimiterPort limiter;
    private final int lookupPerMinute;

    public InternalCustomersController(CustomerAdminApi customers, RateLimiterPort limiter,
                                       @Value("${identity.internal.customer-lookup-rate-per-minute:600}")
                                       int lookupPerMinute) {
        this.customers = customers;
        this.limiter = limiter;
        this.lookupPerMinute = lookupPerMinute;
    }

    @PostMapping("/lookup")
    public ResponseEntity<CustomerStatus> lookup(@Valid @RequestBody LookupBody body, Authentication caller) {
        if (!limiter.tryAcquire("internal:customer-lookup:" + caller.getName(), lookupPerMinute,
                Duration.ofMinutes(1))) {
            throw new DomainException(IdentityError.RATE_LIMITED, null, 60L);
        }
        CustomerStatus found = customers.lookupByPhone(body.phone(), caller.getName())
                .orElseThrow(() -> new DomainException(IdentityError.NOT_FOUND));
        return ResponseEntity.ok().cacheControl(CacheControl.noStore()).body(found);
    }

    @PostMapping("/status")
    public ResponseEntity<List<CustomerStatus>> statuses(@Valid @RequestBody StatusBody body) {
        return ResponseEntity.ok().cacheControl(CacheControl.noStore()).body(customers.statuses(body.userIds()));
    }

    @GetMapping("/{userId}")
    public ResponseEntity<CustomerAccountDetail> detail(@PathVariable("userId") UUID userId, Authentication caller) {
        CustomerAccountDetail detail = customers.detail(userId, caller.getName())
                .orElseThrow(() -> new DomainException(IdentityError.NOT_FOUND));
        return ResponseEntity.ok().cacheControl(CacheControl.noStore()).body(detail);
    }

    @PostMapping("/{userId}/disable")
    @ResponseStatus(HttpStatus.NO_CONTENT)
    public void disable(@PathVariable("userId") UUID userId, @Valid @RequestBody DisableBody body) {
        customers.disable(userId, body.reasonCode(), body.actorUserId());
    }

    @PostMapping("/{userId}/enable")
    @ResponseStatus(HttpStatus.NO_CONTENT)
    public void enable(@PathVariable("userId") UUID userId, @Valid @RequestBody EnableBody body) {
        customers.enable(userId, body.actorUserId());
    }

    public record LookupBody(@NotBlank @Size(max = 32) String phone) {

        @Override
        public String toString() {
            return "LookupBody[phone=***]";
        }
    }

    public record StatusBody(@NotNull @Size(max = CustomerAdminApi.MAX_STATUS_BATCH) List<@NotNull UUID> userIds) {
    }

    public record DisableBody(@NotBlank @Size(max = 64) String reasonCode, @NotNull UUID actorUserId) {
    }

    public record EnableBody(@NotNull UUID actorUserId) {
    }
}
