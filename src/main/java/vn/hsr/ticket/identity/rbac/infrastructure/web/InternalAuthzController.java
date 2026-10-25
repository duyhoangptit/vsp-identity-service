package vn.hsr.ticket.identity.rbac.infrastructure.web;

import java.util.UUID;
import org.springframework.http.CacheControl;
import org.springframework.http.ResponseEntity;
import org.springframework.web.bind.annotation.GetMapping;
import org.springframework.web.bind.annotation.PathVariable;
import org.springframework.web.bind.annotation.RequestMapping;
import org.springframework.web.bind.annotation.RestController;
import vn.hsr.ticket.identity.rbac.api.AuthzContextView;
import vn.hsr.ticket.identity.rbac.api.RbacApi;

/**
 * Vai trò, permission và phạm vi hiện hành của một người dùng cho các BC (CLAUDE.md mục 8.3). Đọc thẳng DB nên mới
 * hơn claim trong token (có thể cũ tới 15 phút). Người gọi xác thực bằng chứng chỉ client, quyền ở
 * {@code identity.internal.authz-context-callers}. Người dùng không có vai trò (hoặc không tồn tại) trả danh sách rỗng.
 */
@RestController
@RequestMapping("/internal/v1/users")
public class InternalAuthzController {

    private final RbacApi rbac;

    public InternalAuthzController(RbacApi rbac) {
        this.rbac = rbac;
    }

    @GetMapping("/{id}/authz-context")
    public ResponseEntity<AuthzContextView> authzContext(@PathVariable("id") UUID id) {
        return ResponseEntity.ok().cacheControl(CacheControl.noStore()).body(rbac.authzContext(id));
    }
}
