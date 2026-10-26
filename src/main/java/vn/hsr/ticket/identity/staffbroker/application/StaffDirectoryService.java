package vn.hsr.ticket.identity.staffbroker.application;

import java.time.Clock;
import java.util.List;
import java.util.TreeSet;
import java.util.UUID;
import vn.hsr.ticket.identity.account.api.AccountApi;
import vn.hsr.ticket.identity.account.api.AccountView;
import vn.hsr.ticket.identity.federation.api.FederationApi;
import vn.hsr.ticket.identity.rbac.api.RbacApi;
import vn.hsr.ticket.identity.shared.kernel.DomainException;
import vn.hsr.ticket.identity.shared.kernel.IdentityError;
import vn.hsr.ticket.identity.shared.kernel.Topics;
import vn.hsr.ticket.identity.shared.port.OutboxPort;
import vn.hsr.ticket.identity.shared.port.PiiCipherPort;
import vn.hsr.ticket.identity.shared.port.UnitOfWorkPort;
import vn.hsr.ticket.identity.staffbroker.api.StaffDirectoryApi;
import vn.hsr.ticket.identity.staffbroker.api.UserProvisionedPayload;
import vn.hsr.ticket.identity.staffbroker.domain.StaffNames;
import vn.hsr.ticket.identity.staffbroker.domain.StaffProfile;
import vn.hsr.ticket.identity.staffbroker.domain.StaffProfileRepository;

/**
 * Tìm kiếm trên bảng của chính module ({@code staff_profile}); trạng thái, vai trò, liên kết SSO lấy qua {@code api}
 * của module khác (không join chéo bảng), nên mỗi trang tốn vài truy vấn mỗi dòng (trang tối đa {@link #MAX_SIZE}).
 */
public class StaffDirectoryService implements StaffDirectoryApi {

    static final int MAX_SIZE = 100;
    static final int MAX_NAME = 150;
    static final String PROVIDER = StaffBrokerService.PROVIDER;

    private final String staffTenant;
    private final StaffProfileRepository profiles;
    private final AccountApi accounts;
    private final RbacApi rbac;
    private final FederationApi federation;
    private final PiiCipherPort cipher;
    private final OutboxPort outbox;
    private final UnitOfWorkPort unitOfWork;
    private final Clock clock;

    public StaffDirectoryService(String staffTenant, StaffProfileRepository profiles, AccountApi accounts,
                                 RbacApi rbac, FederationApi federation, PiiCipherPort cipher, OutboxPort outbox,
                                 UnitOfWorkPort unitOfWork, Clock clock) {
        this.staffTenant = staffTenant;
        this.profiles = profiles;
        this.accounts = accounts;
        this.rbac = rbac;
        this.federation = federation;
        this.cipher = cipher;
        this.outbox = outbox;
        this.unitOfWork = unitOfWork;
        this.clock = clock;
    }

    @Override
    public StaffPage search(String q, int page, int size) {
        if (page < 0 || size < 1 || size > MAX_SIZE) {
            throw new DomainException(IdentityError.VALIDATION_FAILED);
        }
        String text = q == null || q.isBlank() ? null : StaffNames.searchForm(q);
        String code = text == null ? null : codeOrNull(q);
        List<StaffSummary> items = profiles.search(text, code, page * size, size).stream().map(this::summary).toList();
        return new StaffPage(items, profiles.count(text, code), page, size);
    }

    @Override
    public UUID provision(ProvisionStaffCommand command) {
        String code = StaffNames.employeeCode(command.employeeCode());
        if (code == null) {
            throw new DomainException(IdentityError.VALIDATION_FAILED, "Cần mã nhân viên");
        }
        String name = command.displayName() == null ? "" : command.displayName().trim();
        if (name.isEmpty() || name.length() > MAX_NAME) {
            throw new DomainException(IdentityError.VALIDATION_FAILED, "Tên hiển thị không hợp lệ");
        }
        String department = StaffNames.employeeCode(command.departmentCode());
        return unitOfWork.execute(() -> {
            if (profiles.findUserIdByEmployeeCode(code).isPresent()) {
                throw new DomainException(IdentityError.IDENTIFIER_EXISTS, "Mã nhân viên đã tồn tại");
            }
            AccountView account = accounts.createProvisionedAccount(staffTenant);
            PiiCipherPort.EncryptedValue enc = cipher.encrypt(name);
            profiles.upsert(new StaffProfile(account.id(), code, enc.ciphertext(), StaffNames.searchForm(name),
                    enc.keyVersion(), department));
            outbox.append(OutboxPort.OutboxMessage.of("UserAccount", account.id().toString(), Topics.USER_PROVISIONED,
                    "UserProvisioned", new UserProvisionedPayload(account.id(), command.provisionedBy(),
                            clock.instant())));
            return account.id();
        });
    }

    private StaffSummary summary(StaffProfile p) {
        String status = accounts.findById(p.userId()).map(AccountView::status).orElse(null);
        return new StaffSummary(p.userId(), p.employeeCode(), cipher.decrypt(p.displayNameEnc(), p.encKeyVersion()),
                p.departmentCode(), status, new TreeSet<>(rbac.activeRoleCodes(p.userId())),
                federation.isLinked(p.userId(), PROVIDER));
    }

    /** Chuỗi tìm cũng có thể là mã nhân viên; không đúng dạng mã thì chỉ tìm theo tên. */
    private static String codeOrNull(String q) {
        try {
            return StaffNames.employeeCode(q);
        } catch (DomainException e) {
            return null;
        }
    }
}
