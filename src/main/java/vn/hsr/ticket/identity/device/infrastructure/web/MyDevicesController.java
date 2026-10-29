package vn.hsr.ticket.identity.device.infrastructure.web;

import java.time.Instant;
import java.util.List;
import java.util.UUID;
import org.springframework.http.CacheControl;
import org.springframework.http.HttpStatus;
import org.springframework.http.ResponseEntity;
import org.springframework.security.core.annotation.AuthenticationPrincipal;
import org.springframework.security.oauth2.jwt.Jwt;
import org.springframework.web.bind.annotation.DeleteMapping;
import org.springframework.web.bind.annotation.GetMapping;
import org.springframework.web.bind.annotation.PathVariable;
import org.springframework.web.bind.annotation.RequestMapping;
import org.springframework.web.bind.annotation.ResponseStatus;
import org.springframework.web.bind.annotation.RestController;
import vn.hsr.ticket.identity.device.api.DeviceApi;
import vn.hsr.ticket.identity.device.api.DevicePlatform;
import vn.hsr.ticket.identity.session.api.SessionApi;
import vn.hsr.ticket.identity.session.api.SessionView;

/**
 * Thiết bị gắn khoá của chính người dùng. Gỡ thiết bị thu hồi khoá và các phiên mở bằng thiết bị đó, không cần
 * step-up vì là thao tác bảo vệ.
 */
@RestController
@RequestMapping("/api/v1/me/devices")
public class MyDevicesController {

    private final DeviceApi devices;
    private final SessionApi sessions;

    public MyDevicesController(DeviceApi devices, SessionApi sessions) {
        this.devices = devices;
        this.sessions = sessions;
    }

    /** {@code current}: thiết bị đã mở phiên của token đang gọi. Có tên thiết bị nên không cho cache. */
    @GetMapping
    public ResponseEntity<List<DeviceResponse>> list(@AuthenticationPrincipal Jwt jwt) {
        UUID currentDevice = sessions.findActive(UUID.fromString(jwt.getClaimAsString("sid")))
                .map(SessionView::userDeviceId).orElse(null);
        List<DeviceResponse> body = devices.listActive(UUID.fromString(jwt.getSubject())).stream()
                .map(d -> new DeviceResponse(d.id(), d.platform(), d.deviceName(), d.hasDeviceKey(),
                        d.firstSeenAt(), d.lastSeenAt(), d.id().equals(currentDevice)))
                .toList();
        return ResponseEntity.ok().cacheControl(CacheControl.noStore()).body(body);
    }

    @DeleteMapping("/{id}")
    @ResponseStatus(HttpStatus.NO_CONTENT)
    public void revoke(@AuthenticationPrincipal Jwt jwt, @PathVariable("id") UUID id) {
        devices.revoke(UUID.fromString(jwt.getSubject()), id);
    }

    public record DeviceResponse(UUID deviceId, DevicePlatform platform, String deviceName, boolean hasDeviceKey,
                                 Instant firstSeenAt, Instant lastSeenAt, boolean current) {
    }
}
