package com.vsp.identity.staffbroker.infrastructure.web;

import java.util.UUID;
import org.springframework.beans.factory.annotation.Value;
import org.springframework.http.CacheControl;
import org.springframework.http.ResponseEntity;
import org.springframework.security.core.annotation.AuthenticationPrincipal;
import org.springframework.security.oauth2.jwt.Jwt;
import org.springframework.web.bind.annotation.GetMapping;
import org.springframework.web.bind.annotation.RequestMapping;
import org.springframework.web.bind.annotation.RestController;
import com.vsp.identity.policy.api.TenantApi;
import com.vsp.identity.shared.kernel.DomainException;
import com.vsp.identity.shared.kernel.IdentityError;
import com.vsp.identity.shared.port.StaffRefPort;

/**
 * Hồ sơ của chính nhân viên đang đăng nhập (mã NV, tên hiển thị đã giải mã) để console hiển thị tên. Tên là PII nên
 * không nằm trong access token; client gọi endpoint này sau khi có phiên. Chỉ nhận token realm nhân viên.
 */
@RestController
@RequestMapping("/api/v1/me/staff-profile")
public class MeStaffProfileController {

    private final StaffRefPort staffRefs;
    private final TenantApi tenants;
    private final String staffTenant;

    public MeStaffProfileController(StaffRefPort staffRefs, TenantApi tenants,
                                    @Value("${identity.staff-tenant:ticket-staff}") String staffTenant) {
        this.staffRefs = staffRefs;
        this.tenants = tenants;
        this.staffTenant = staffTenant;
    }

    @GetMapping
    public ResponseEntity<StaffProfileResponse> profile(@AuthenticationPrincipal Jwt jwt) {
        String staffIssuer = tenants.requireByCode(staffTenant).issuer();
        if (jwt.getIssuer() == null || !staffIssuer.equals(jwt.getIssuer().toString())) {
            throw new DomainException(IdentityError.FORBIDDEN);
        }
        StaffRefPort.StaffRef ref = staffRefs.ref(UUID.fromString(jwt.getSubject()));
        if (ref == null) {
            throw new DomainException(IdentityError.NOT_FOUND, "Không tìm thấy hồ sơ nhân viên");
        }
        return ResponseEntity.ok().cacheControl(CacheControl.noStore())
                .body(new StaffProfileResponse(ref.userId(), ref.employeeCode(), ref.displayName()));
    }

    public record StaffProfileResponse(UUID userId, String employeeCode, String displayName) {

        @Override
        public String toString() {
            return "StaffProfileResponse[userId=" + userId + "]";
        }
    }
}
