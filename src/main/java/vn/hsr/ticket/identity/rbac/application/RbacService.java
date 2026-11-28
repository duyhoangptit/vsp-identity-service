package vn.hsr.ticket.identity.rbac.application;

import java.time.Clock;
import java.time.Duration;
import java.util.ArrayList;
import java.util.Collection;
import java.util.Comparator;
import java.util.HashMap;
import java.util.HashSet;
import java.util.List;
import java.util.Map;
import java.util.Objects;
import java.util.Set;
import java.util.TreeMap;
import java.util.TreeSet;
import java.util.UUID;
import vn.hsr.ticket.identity.account.api.AccountApi;
import vn.hsr.ticket.identity.policy.api.TenantApi;
import vn.hsr.ticket.identity.policy.api.TenantView;
import vn.hsr.ticket.identity.rbac.api.AppAccessApi;
import vn.hsr.ticket.identity.rbac.api.AssignRoleCommand;
import vn.hsr.ticket.identity.rbac.api.ApplicationView;
import vn.hsr.ticket.identity.rbac.api.AssignmentOutcome;
import vn.hsr.ticket.identity.rbac.api.AssignmentRequestView;
import vn.hsr.ticket.identity.rbac.api.AuthzContextView.RoleGrant;
import vn.hsr.ticket.identity.rbac.api.AuthzContextView;
import vn.hsr.ticket.identity.rbac.api.RbacApi;
import vn.hsr.ticket.identity.rbac.api.RecertificationDueView;
import vn.hsr.ticket.identity.rbac.api.RoleAssignedPayload;
import vn.hsr.ticket.identity.rbac.api.RoleRecertificationDuePayload;
import vn.hsr.ticket.identity.rbac.api.RoleRecertifiedPayload;
import vn.hsr.ticket.identity.rbac.api.RoleRevokedPayload;
import vn.hsr.ticket.identity.rbac.api.RoleView;
import vn.hsr.ticket.identity.rbac.domain.Application;
import vn.hsr.ticket.identity.rbac.domain.ApplicationRepository;
import vn.hsr.ticket.identity.rbac.domain.AssignmentStatus;
import vn.hsr.ticket.identity.rbac.domain.GrantSource;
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
 * Phân quyền RBAC + ABAC cho realm nhân viên. Vai trò nhạy cảm cần duyệt bốn mắt, và chỉ có hiệu lực khi người được
 * gán đã xác thực MFA: duyệt lúc người đó chưa có phiên MFA thì vào PENDING_MFA, lần đăng nhập MFA kế tiếp chuyển sang
 * ACTIVE ({@link #activatePendingMfa}); quá hạn thì bị khoá ({@link #lockExpiredPendingMfa}, CLAUDE.md mục 7.4).
 */
public class RbacService implements RbacApi {

    static final int MAX_REASON = 500;
    static final int DEFAULT_REQUEST_LIMIT = 100;
    static final int MAX_REQUEST_LIMIT = 500;

    private final RoleRepository roles;
    private final RbacRepository repository;
    private final ApplicationRepository applications;
    private final vn.hsr.ticket.identity.rbac.domain.PermissionRepository permissionCatalog;
    private final TenantApi tenants;
    private final vn.hsr.ticket.identity.policy.api.PolicyApi policies;
    private final SessionApi sessions;
    private final AccountApi accounts;
    private final OutboxPort outbox;
    private final UnitOfWorkPort unitOfWork;
    private final Clock clock;

    public RbacService(RoleRepository roles, RbacRepository repository, ApplicationRepository applications,
                       vn.hsr.ticket.identity.rbac.domain.PermissionRepository permissionCatalog, TenantApi tenants, vn.hsr.ticket.identity.policy.api.PolicyApi policies, SessionApi sessions,
                       AccountApi accounts, OutboxPort outbox, UnitOfWorkPort unitOfWork, Clock clock) {
        this.policies = policies;
        this.permissionCatalog = permissionCatalog;
        this.roles = roles;
        this.repository = repository;
        this.applications = applications;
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
        requireActiveApplication(role);
        if (role.archived()) {
            throw new DomainException(IdentityError.VALIDATION_FAILED, "Vai trò đã lưu trữ");
        }
        Map<String, Object> scope = command.scope() == null ? Map.of() : command.scope();
        for (String key : role.requiredScopeKeys()) {
            if (!scope.containsKey(key)) {
                throw new DomainException(IdentityError.SCOPE_REQUIRED);
            }
        }
        if (role.requiredScopeKeys().contains(AppAccessApi.SCOPE_KEY)) {
            validateApplicationsScope(scope.get(AppAccessApi.SCOPE_KEY));
        }
        String reason = normalizeReason(command.reason());
        // Vai trò của identity (hoặc mang quyền identity.*) luôn qua bốn mắt dù policy tắt: không thì USER_ADMIN tự
        // cấp SYSTEM_ADMIN cho mình.
        boolean fourEyes = policies.forTenantCode(command.tenantCode()).roles().fourEyesApproval() || identityRole(role);
        if (role.sensitive() && !fourEyes && command.userId().equals(command.requestedBy())) {
            throw new DomainException(IdentityError.FORBIDDEN, "Không tự cấp vai trò nhạy cảm cho chính mình");
        }
        return unitOfWork.execute(() -> {
            var now = clock.instant();
            if (role.sensitive() && !fourEyes) {
                // Duyệt chéo đang tắt (policy): người gán đóng vai người duyệt, vẫn bắt buộc MFA như nhánh approve.
                // Đang ACTIVE (gán lại để đổi phạm vi, lý do) thì giữ ACTIVE, không hạ về PENDING_MFA.
                boolean alreadyActive = repository.find(command.userId(), role.id())
                        .map(r -> r.status() == AssignmentStatus.ACTIVE).orElse(false);
                if (!alreadyActive && !hasMfaSession(command.userId())) {
                    UserRole pending = new UserRole(command.userId(), role.id(), scope,
                            AssignmentStatus.PENDING_APPROVAL, null, command.requestedBy(), GrantSource.ADMIN, null,
                            reason);
                    pending.awaitMfa(now);
                    repository.save(pending);
                    return new AssignmentOutcome(false, null);
                }
                activate(command.userId(), role, scope, command.requestedBy(), GrantSource.ADMIN, reason);
                return new AssignmentOutcome(true, null);
            }
            if (role.sensitive()) {
                var request = repository.save(new RoleAssignmentRequest(Ulid.next(clock), command.userId(),
                        role.id(), command.requestedBy(), scope, now, reason));
                return new AssignmentOutcome(false, request.id());
            }
            activate(command.userId(), role, scope, command.requestedBy(), GrantSource.ADMIN, reason);
            return new AssignmentOutcome(true, null);
        });
    }

    @Override
    public void approve(UUID requestId, UUID approverId) {
        unitOfWork.run(() -> {
            RoleAssignmentRequest request = repository.findRequest(requestId)
                    .orElseThrow(() -> new DomainException(IdentityError.NOT_FOUND));
            Role role = roleById(request);
            requireActiveApplication(role);
            request.approve(approverId, clock.instant());
            repository.save(request);
            if (role.sensitive() && !hasMfaSession(request.userId())) {
                UserRole pending = new UserRole(request.userId(), role.id(), request.scope(),
                        AssignmentStatus.PENDING_APPROVAL, null, approverId, GrantSource.ADMIN, null,
                        request.reason());
                pending.awaitMfa(clock.instant());
                repository.save(pending);
                return;
            }
            activate(request.userId(), role, request.scope(), approverId, GrantSource.ADMIN, request.reason());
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
        Map<String, String> descriptions = new HashMap<>();
        permissionCatalog.findAll().forEach(p -> descriptions.put(p.code(), p.descriptionVi()));
        return roles.findAllByTenant(tenant.id()).stream().filter(r -> !r.archived())
                .map(r -> {
                    Map<String, String> described = new TreeMap<>();
                    r.permissions().forEach(code -> described.put(code, descriptions.get(code)));
                    return new RoleView(r.code(), r.sensitive(), r.requiredScopeKeys(), r.permissions(),
                            r.application(), r.nameVi(), java.util.Collections.unmodifiableMap(described));
                }).toList();
    }

    @Override
    public List<AssignmentRequestView> requests(String tenantCode, vn.hsr.ticket.identity.rbac.api.RequestQuery query) {
        RoleAssignmentRequest.Status status;
        try {
            status = RoleAssignmentRequest.Status.valueOf(query.status() == null ? "PENDING" : query.status());
        } catch (IllegalArgumentException e) {
            throw new DomainException(IdentityError.VALIDATION_FAILED, "Trạng thái yêu cầu không hợp lệ");
        }
        int limit = query.limit() == null ? DEFAULT_REQUEST_LIMIT : query.limit();
        if (limit < 1 || limit > MAX_REQUEST_LIMIT) {
            throw new DomainException(IdentityError.VALIDATION_FAILED, "limit phải từ 1 đến 500");
        }
        TenantView tenant = tenants.requireByCode(tenantCode);
        boolean pending = status == RoleAssignmentRequest.Status.PENDING;
        // Có lọc application thì lấy hết rồi mới cắt limit, để trang không rỗng khi các yêu cầu mới nhất thuộc app
        // khác (bảng chỉ có yêu cầu của vai trò nhạy cảm nên nhỏ).
        int fetch = pending || query.applications() != null ? 0 : limit;
        var stream = repository.findRequests(tenant.id(), status, query.userId(), fetch).stream()
                .map(this::requestView)
                .filter(q -> query.applications() == null || query.applications().contains(q.application()));
        return (pending ? stream : stream.limit(limit)).toList();
    }

    private AssignmentRequestView requestView(RoleAssignmentRequest q) {
        Role role = roleById(q);
        return new AssignmentRequestView(q.id(), q.userId(), role.code(), q.scope(), q.requestedBy(), q.createdAt(),
                role.application(), q.status().name(), role.nameVi(), role.sensitive(), q.reason(), q.approver(),
                q.decidedAt());
    }

    /** Người dùng còn vai trò ACTIVE khác (chưa lưu trữ) mang {@code identity.user.manage} ngoài {@code roleId}. */
    private boolean holdsOtherManagerRole(UUID userId, int roleId) {
        return repository.findActiveByUser(userId).stream()
                .filter(r -> r.status() == AssignmentStatus.ACTIVE && r.roleId() != roleId)
                .map(r -> roles.findById(r.roleId()).orElse(null))
                .anyMatch(r -> r != null && !r.archived() && r.permissions().contains(AppAccessApi.GLOBAL_GRANT));
    }

    @Override
    public void ensureNotLastManager(String tenantCode, UUID userId) {
        TenantView tenant = tenants.requireByCode(tenantCode);
        Set<Integer> managerRoles = new HashSet<>();
        roles.findAllByTenant(tenant.id()).stream().filter(r -> !r.archived())
                .filter(r -> r.permissions().contains(AppAccessApi.GLOBAL_GRANT)).forEach(r -> managerRoles.add(r.id()));
        boolean another = !managerRoles.isEmpty() && repository.findActiveUserIds(managerRoles).stream()
                .filter(id -> !id.equals(userId))
                .anyMatch(id -> accounts.findById(id).map(a -> a.active()).orElse(false));
        if (!another) {
            throw new DomainException(IdentityError.IN_USE, "Không thể gỡ quản trị viên cuối cùng");
        }
    }

    @Override
    public Set<UUID> activeHolders(String tenantCode, String roleCode, String application) {
        TenantView tenant = tenants.requireByCode(tenantCode);
        Set<Integer> ids = new HashSet<>();
        roles.findAllByTenant(tenant.id()).stream().filter(r -> !r.archived())
                .filter(r -> roleCode == null || r.code().equals(roleCode))
                .filter(r -> application == null || r.application().equals(application))
                .forEach(r -> ids.add(r.id()));
        return ids.isEmpty() ? Set.of() : repository.findActiveUserIds(ids);
    }

    @Override
    public List<vn.hsr.ticket.identity.rbac.api.UserRoleView> rolesOf(UUID userId) {
        List<vn.hsr.ticket.identity.rbac.api.UserRoleView> result = new ArrayList<>();
        for (UserRole r : repository.findNotRevokedByUser(userId)) {
            roles.findById(r.roleId()).ifPresent(role -> result.add(new vn.hsr.ticket.identity.rbac.api.UserRoleView(
                    role.code(), role.nameVi(), role.application(), role.sensitive(), r.status().name(), r.scope(),
                    r.source().name(), r.grantReason(), r.grantedBy(), r.grantedAt(), r.lastRecertifiedAt())));
        }
        result.sort(Comparator.comparing(vn.hsr.ticket.identity.rbac.api.UserRoleView::application)
                .thenComparing(vn.hsr.ticket.identity.rbac.api.UserRoleView::roleCode));
        return result;
    }

    @Override
    public List<ApplicationView> applications() {
        return applications.findAll().stream().filter(Application::active)
                .map(a -> new ApplicationView(a.code(), a.nameVi())).toList();
    }

    @Override
    public List<AssignmentRequestView> pendingRequests(String tenantCode) {
        return requests(tenantCode, new vn.hsr.ticket.identity.rbac.api.RequestQuery("PENDING", null, null));
    }

    @Override
    public void revoke(String tenantCode, UUID userId, String roleCode, UUID revokedBy) {
        TenantView tenant = tenants.requireByCode(tenantCode);
        Role role = roles.findByCode(tenant.id(), roleCode)
                .orElseThrow(() -> new DomainException(IdentityError.NOT_FOUND));
        unitOfWork.run(() -> {
            UserRole userRole = repository.find(userId, role.id())
                    .orElseThrow(() -> new DomainException(IdentityError.NOT_FOUND));
            if (userRole.status() == AssignmentStatus.ACTIVE && role.permissions().contains(AppAccessApi.GLOBAL_GRANT)
                    && !holdsOtherManagerRole(userId, role.id())) {
                ensureNotLastManager(tenantCode, userId);
            }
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

    @Override
    public int activatePendingMfa(UUID userId) {
        return unitOfWork.execute(() -> {
            List<UserRole> pending = repository.findByUserAndStatus(userId, AssignmentStatus.PENDING_MFA);
            var now = clock.instant();
            for (UserRole userRole : pending) {
                Role role = roles.findById(userRole.roleId()).orElseThrow();
                userRole.activate(now);
                repository.save(userRole);
                outbox.append(OutboxPort.OutboxMessage.of("UserRole", userId.toString(), Topics.ROLE_ASSIGNED,
                        "RoleAssigned", new RoleAssignedPayload(userId, role.code(), userRole.scope(),
                                userRole.grantedBy(), now)));
            }
            return pending.size();
        });
    }

    @Override
    public int lockExpiredPendingMfa(Duration deadline) {
        return unitOfWork.execute(() -> {
            var now = clock.instant();
            List<UserRole> expired = repository.findByStatusBefore(AssignmentStatus.PENDING_MFA, now.minus(deadline));
            for (UserRole userRole : expired) {
                Role role = roles.findById(userRole.roleId()).orElseThrow();
                userRole.lock();
                repository.save(userRole);
                outbox.append(OutboxPort.OutboxMessage.of("UserRole", userRole.userId().toString(),
                        Topics.ROLE_REVOKED, "RoleRevoked",
                        new RoleRevokedPayload(userRole.userId(), role.code(), null, now)));
            }
            return expired.size();
        });
    }

    @Override
    public int expirePendingRequests(Duration ttl) {
        var now = clock.instant();
        return unitOfWork.execute(() -> repository.expirePendingRequests(now.minus(ttl), now));
    }

    @Override
    public List<RecertificationDueView> recertificationDue(String tenantCode, Duration every, int limit) {
        TenantView tenant = tenants.requireByCode(tenantCode);
        return repository.findRecertificationDue(tenant.id(), clock.instant().minus(every), limit).stream()
                .map(r -> {
                    Role role = roles.findById(r.roleId()).orElseThrow();
                    return new RecertificationDueView(r.userId(), role.code(), r.scope(), r.reviewedAt(),
                            r.reviewedAt().plus(every), role.application(), r.grantedAt(), r.grantedBy());
                }).toList();
    }

    @Override
    public int remindRecertification(String tenantCode, Duration every, int limit) {
        List<RecertificationDueView> due = recertificationDue(tenantCode, every, limit);
        unitOfWork.run(() -> due.forEach(d -> outbox.append(OutboxPort.OutboxMessage.of("UserRole",
                d.userId().toString(), Topics.ROLE_RECERTIFICATION_DUE, "RoleRecertificationDue",
                new RoleRecertificationDuePayload(d.userId(), d.roleCode(), d.lastReviewedAt(), d.dueAt())))));
        return due.size();
    }

    @Override
    public void recertify(String tenantCode, UUID userId, String roleCode, UUID recertifiedBy) {
        if (userId.equals(recertifiedBy)) {
            throw new DomainException(IdentityError.FORBIDDEN, "Không tự rà soát quyền của chính mình");
        }
        TenantView tenant = tenants.requireByCode(tenantCode);
        Role role = roles.findByCode(tenant.id(), roleCode)
                .orElseThrow(() -> new DomainException(IdentityError.NOT_FOUND));
        unitOfWork.run(() -> {
            UserRole userRole = repository.find(userId, role.id())
                    .filter(r -> r.status() == AssignmentStatus.ACTIVE)
                    .orElseThrow(() -> new DomainException(IdentityError.NOT_FOUND));
            var now = clock.instant();
            userRole.recertify(now);
            repository.save(userRole);
            outbox.append(OutboxPort.OutboxMessage.of("UserRole", userId.toString(), Topics.ROLE_RECERTIFIED,
                    "RoleRecertified", new RoleRecertifiedPayload(userId, role.code(), recertifiedBy, now)));
        });
    }

    /**
     * Phạm vi {@code applications} (vai trò APP_ACCESS_MANAGER): mảng chuỗi không rỗng, mỗi phần tử là {@code "*"}
     * hoặc {@code app_code} đang ACTIVE khác {@code identity} (spec 5.1).
     */
    private void validateApplicationsScope(Object value) {
        if (!(value instanceof Collection<?> codes) || codes.isEmpty()) {
            throw new DomainException(IdentityError.VALIDATION_FAILED,
                    "Phạm vi applications phải là danh sách mã ứng dụng");
        }
        for (Object code : codes) {
            boolean valid = AppAccessApi.ALL.equals(code)
                    || (code instanceof String app && !AppAccessService.IDENTITY_APP.equals(app)
                    && applications.findByCode(app).map(Application::active).orElse(false));
            if (!valid) {
                throw new DomainException(IdentityError.VALIDATION_FAILED, "Mã ứng dụng trong phạm vi không hợp lệ");
            }
        }
    }

    /** Application của vai trò {@code DISABLED} (hoặc không có) thì không cấp mới: {@code VALIDATION_FAILED}. */
    private void requireActiveApplication(Role role) {
        if (!applicationActive(role)) {
            throw new DomainException(IdentityError.VALIDATION_FAILED, "Ứng dụng của vai trò đang tắt");
        }
    }

    private boolean applicationActive(Role role) {
        return applications.findByCode(role.application()).map(Application::active).orElse(false);
    }

    /** Có phiên còn hiệu lực đã xác thực MFA (nhân viên: mọi phiên SSO đều bắt buộc {@code amr=mfa}). */
    private boolean hasMfaSession(UUID userId) {
        return sessions.listActive(userId).stream().anyMatch(s -> s.authMethods().contains("mfa"));
    }

    @Override
    public void syncGroupRoles(String tenantCode, UUID userId, Set<String> entitledRoleCodes) {
        TenantView tenant = tenants.requireByCode(tenantCode);
        unitOfWork.run(() -> {
            Map<Integer, UserRole> active = new HashMap<>();
            repository.findActiveByUser(userId).stream().filter(r -> r.status() == AssignmentStatus.ACTIVE)
                    .forEach(r -> active.put(r.roleId(), r));
            Set<Integer> entitled = new HashSet<>();
            for (String code : entitledRoleCodes) {
                Role role = roles.findByCode(tenant.id(), code).orElse(null);
                // Phòng thủ thêm ngoài truy vấn mapping: vai trò nhạy cảm hay cần phạm vi không bao giờ tự cấp.
                if (role == null || role.sensitive() || !role.requiredScopeKeys().isEmpty()) {
                    continue;
                }
                entitled.add(role.id());
                // App tắt: không cấp mới; vai trò group đã cấp vẫn giữ tới khi group thôi cấp.
                if (!active.containsKey(role.id()) && applicationActive(role)) {
                    activate(userId, role, Map.of(), null, GrantSource.SSO_GROUP, null);
                }
            }
            for (UserRole userRole : active.values()) {
                if (userRole.source() == GrantSource.SSO_GROUP && !entitled.contains(userRole.roleId())) {
                    Role role = roles.findById(userRole.roleId()).orElseThrow();
                    userRole.revoke();
                    repository.save(userRole);
                    outbox.append(OutboxPort.OutboxMessage.of("UserRole", userId.toString(), Topics.ROLE_REVOKED,
                            "RoleRevoked", new RoleRevokedPayload(userId, role.code(), null, clock.instant())));
                }
            }
        });
    }

    @Override
    public AuthzContextView authzContext(UUID userId) {
        List<RoleGrant> grants = new ArrayList<>();
        Set<String> permissions = new TreeSet<>();
        Map<String, Set<String>> attrs = new TreeMap<>();
        for (UserRole userRole : repository.findActiveByUser(userId)) {
            if (userRole.status() != AssignmentStatus.ACTIVE) {
                continue;
            }
            Role role = roles.findById(userRole.roleId()).orElse(null);
            if (role == null) {
                continue;
            }
            Map<String, List<String>> scope = normalize(userRole.scope());
            grants.add(new RoleGrant(role.code(), new TreeSet<>(role.permissions()), scope, role.application()));
            permissions.addAll(role.permissions());
            scope.forEach((key, values) -> attrs.computeIfAbsent(key, k -> new TreeSet<>()).addAll(values));
        }
        grants.sort(Comparator.comparing(RoleGrant::roleCode));
        Map<String, List<String>> merged = new TreeMap<>();
        attrs.forEach((key, values) -> merged.put(key, List.copyOf(values)));
        return new AuthzContextView(userId, List.copyOf(grants), permissions, merged);
    }

    /** Giá trị phạm vi trong jsonb có thể là mảng hoặc một giá trị đơn: luôn trả danh sách chuỗi. */
    private static Map<String, List<String>> normalize(Map<String, Object> scope) {
        Map<String, List<String>> result = new TreeMap<>();
        scope.forEach((key, value) -> {
            if (value instanceof Collection<?> many) {
                result.put(key, many.stream().filter(Objects::nonNull).map(String::valueOf).sorted().toList());
            } else if (value != null) {
                result.put(key, List.of(String.valueOf(value)));
            }
        });
        return result;
    }

    private static boolean identityRole(Role role) {
        return AppAccessService.IDENTITY_APP.equals(role.application())
                || role.permissions().stream().anyMatch(p -> p.startsWith(AppAccessService.IDENTITY_APP + "."));
    }

    /** Lý do gán: cắt khoảng trắng, rỗng thành null, tối đa {@value #MAX_REASON} ký tự. */
    private static String normalizeReason(String reason) {
        if (reason == null || reason.isBlank()) {
            return null;
        }
        String trimmed = reason.trim();
        if (trimmed.length() > MAX_REASON) {
            throw new DomainException(IdentityError.VALIDATION_FAILED, "Lý do tối đa 500 ký tự");
        }
        return trimmed;
    }

    private void activate(UUID userId, Role role, Map<String, Object> scope, UUID approvedBy, GrantSource source,
                          String reason) {
        var now = clock.instant();
        UserRole userRole = new UserRole(userId, role.id(), scope, AssignmentStatus.PENDING_APPROVAL, null,
                approvedBy, source, null, reason);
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
