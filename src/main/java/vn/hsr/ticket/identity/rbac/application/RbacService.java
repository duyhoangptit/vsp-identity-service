package vn.hsr.ticket.identity.rbac.application;

import java.time.Clock;
import java.util.HashSet;
import java.util.List;
import java.util.Map;
import java.util.Set;
import java.util.UUID;
import vn.hsr.ticket.identity.account.api.AccountApi;
import vn.hsr.ticket.identity.policy.api.TenantApi;
import vn.hsr.ticket.identity.policy.api.TenantView;
import vn.hsr.ticket.identity.rbac.api.AssignRoleCommand;
import vn.hsr.ticket.identity.rbac.api.AssignmentOutcome;
import vn.hsr.ticket.identity.rbac.api.AssignmentRequestView;
import vn.hsr.ticket.identity.rbac.api.RoleView;
import vn.hsr.ticket.identity.rbac.api.RbacApi;
import vn.hsr.ticket.identity.rbac.api.RoleAssignedPayload;
import vn.hsr.ticket.identity.rbac.api.RoleRevokedPayload;
import vn.hsr.ticket.identity.rbac.domain.AssignmentStatus;
import vn.hsr.ticket.identity.rbac.domain.RbacRepository;
import vn.hsr.ticket.identity.rbac.domain.Role;
import vn.hsr.ticket.identity.rbac.domain.RoleAssignmentRequest;
import vn.hsr.ticket.identity.rbac.domain.RoleRepository;
import vn.hsr.ticket.identity.rbac.domain.UserRole;
import vn.hsr.ticket.identity.session.api.SessionApi;
import vn.hsr.ticket.identity.shared.kernel.DomainException;
import vn.hsr.ticket.identity.shared.kernel.IdentityError;
import vn.hsr.ticket.identity.shared.kernel.Topics;
import vn.hsr.ticket.identity.shared.kernel.Ulid;
import vn.hsr.ticket.identity.shared.port.OutboxPort;
import vn.hsr.ticket.identity.shared.port.UnitOfWorkPort;

/**
 * Phân quyền RBAC + ABAC cho realm nhân viên. Vai trò nhạy cảm cần duyệt bốn mắt.
 * TODO(mfa-gate): vai trò nhạy cảm sau khi duyệt chuyển PENDING_MFA tới khi người được gán đăng ký MFA (CLAUDE.md mục 7).
 */
public class RbacService implements RbacApi {

    private final RoleRepository roles;
    private final RbacRepository repository;
    private final TenantApi tenants;
    private final SessionApi sessions;
    private final AccountApi accounts;
    private final OutboxPort outbox;
    private final UnitOfWorkPort unitOfWork;
    private final Clock clock;

    public RbacService(RoleRepository roles, RbacRepository repository, TenantApi tenants, SessionApi sessions,
                       AccountApi accounts, OutboxPort outbox, UnitOfWorkPort unitOfWork, Clock clock) {
        this.roles = roles;
        this.repository = repository;
        this.tenants = tenants;
        this.sessions = sessions;
        this.accounts = accounts;
        this.outbox = outbox;
        this.unitOfWork = unitOfWork;
        this.clock = clock;
    }

    @Override
    public AssignmentOutcome assign(AssignRoleCommand command) {
        TenantView tenant = tenants.requireByCode(command.tenantCode());
        Role role = roles.findByCode(tenant.id(), command.roleCode())
                .orElseThrow(() -> new DomainException(IdentityError.NOT_FOUND, "Không tìm thấy vai trò"));
        // Chỉ gán cho tài khoản cùng realm với vai trò; tài khoản lạ trả 404 thay vì lỗi khoá ngoại.
        accounts.findById(command.userId()).filter(a -> a.tenantId() == tenant.id())
                .orElseThrow(() -> new DomainException(IdentityError.NOT_FOUND, "Không tìm thấy người dùng"));
        Map<String, Object> scope = command.scope() == null ? Map.of() : command.scope();
        for (String key : role.requiredScopeKeys()) {
            if (!scope.containsKey(key)) {
                throw new DomainException(IdentityError.SCOPE_REQUIRED);
            }
        }
        return unitOfWork.execute(() -> {
            var now = clock.instant();
            if (role.sensitive()) {
                var request = repository.save(new RoleAssignmentRequest(Ulid.next(clock), command.userId(),
                        role.id(), command.requestedBy(), scope, now));
                return new AssignmentOutcome(false, request.id());
            }
            activate(command.userId(), role, scope, command.requestedBy());
            return new AssignmentOutcome(true, null);
        });
    }

    @Override
    public void approve(UUID requestId, UUID approverId) {
        unitOfWork.run(() -> {
            RoleAssignmentRequest request = repository.findRequest(requestId)
                    .orElseThrow(() -> new DomainException(IdentityError.NOT_FOUND));
            request.approve(approverId, clock.instant());
            repository.save(request);
            Role role = roleById(request);
            activate(request.userId(), role, request.scope(), approverId);
        });
    }

    @Override
    public void reject(UUID requestId, UUID approverId) {
        unitOfWork.run(() -> {
            RoleAssignmentRequest request = repository.findRequest(requestId)
                    .orElseThrow(() -> new DomainException(IdentityError.NOT_FOUND));
            request.reject(approverId, clock.instant());
            repository.save(request);
        });
    }

    @Override
    public List<RoleView> listRoles(String tenantCode) {
        TenantView tenant = tenants.requireByCode(tenantCode);
        return roles.findAllByTenant(tenant.id()).stream()
                .map(r -> new RoleView(r.code(), r.sensitive(), r.requiredScopeKeys(), r.permissions())).toList();
    }

    @Override
    public List<AssignmentRequestView> pendingRequests(String tenantCode) {
        TenantView tenant = tenants.requireByCode(tenantCode);
        return repository.findPendingRequests(tenant.id()).stream()
                .map(q -> new AssignmentRequestView(q.id(), q.userId(), roleById(q).code(), q.scope(),
                        q.requestedBy(), q.createdAt())).toList();
    }

    @Override
    public void revoke(String tenantCode, UUID userId, String roleCode, UUID revokedBy) {
        TenantView tenant = tenants.requireByCode(tenantCode);
        Role role = roles.findByCode(tenant.id(), roleCode)
                .orElseThrow(() -> new DomainException(IdentityError.NOT_FOUND));
        unitOfWork.run(() -> {
            UserRole userRole = repository.find(userId, role.id())
                    .orElseThrow(() -> new DomainException(IdentityError.NOT_FOUND));
            userRole.revoke();
            repository.save(userRole);
            // Quyền nằm trong access token đã cấp: thu hồi phiên để token cũ hết hiệu lực ngay.
            sessions.revokeAll(userId, "ADMIN");
            outbox.append(OutboxPort.OutboxMessage.of("UserRole", userId.toString(), Topics.ROLE_REVOKED,
                    "RoleRevoked", new RoleRevokedPayload(userId, role.code(), revokedBy, clock.instant())));
        });
    }

    @Override
    public Set<String> activeRoleCodes(UUID userId) {
        Set<String> codes = new HashSet<>();
        for (UserRole userRole : repository.findActiveByUser(userId)) {
            if (userRole.status() == AssignmentStatus.ACTIVE) {
                roles.findById(userRole.roleId()).ifPresent(r -> codes.add(r.code()));
            }
        }
        return codes;
    }

    @Override
    public Set<String> permissionsOf(UUID userId) {
        Set<String> permissions = new HashSet<>();
        List<UserRole> active = repository.findActiveByUser(userId);
        for (UserRole userRole : active) {
            if (userRole.status() == AssignmentStatus.ACTIVE) {
                permissions.addAll(rolePermissions(userRole.roleId()));
            }
        }
        return permissions;
    }

    private void activate(UUID userId, Role role, Map<String, Object> scope, UUID approvedBy) {
        var now = clock.instant();
        UserRole userRole = new UserRole(userId, role.id(), scope, AssignmentStatus.PENDING_APPROVAL, null);
        userRole.activate(now);
        repository.save(userRole);
        outbox.append(OutboxPort.OutboxMessage.of("UserRole", userId.toString(), Topics.ROLE_ASSIGNED,
                "RoleAssigned", new RoleAssignedPayload(userId, role.code(), scope, approvedBy, now)));
    }

    private Role roleById(RoleAssignmentRequest request) {
        return roles.findById(request.roleId())
                .orElseThrow(() -> new DomainException(IdentityError.NOT_FOUND));
    }

    private Set<String> rolePermissions(int roleId) {
        return roles.findById(roleId).map(Role::permissions).orElse(Set.of());
    }
}
