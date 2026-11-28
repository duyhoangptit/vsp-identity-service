package com.vsp.identity.account.application;

import java.time.Clock;
import java.time.Instant;
import java.util.UUID;
import com.vsp.identity.account.api.AccountErasureApi;
import com.vsp.identity.account.api.UserErasedPayload;
import com.vsp.identity.account.domain.AccountStatus;
import com.vsp.identity.account.domain.UserAccount;
import com.vsp.identity.account.domain.UserAccountRepository;
import com.vsp.identity.credential.api.CredentialApi;
import com.vsp.identity.device.api.DeviceApi;
import com.vsp.identity.federation.api.FederationApi;
import com.vsp.identity.session.api.SessionApi;
import com.vsp.identity.shared.kernel.Topics;
import com.vsp.identity.shared.port.OutboxPort;
import com.vsp.identity.shared.port.UnitOfWorkPort;

/**
 * Một transaction cho toàn bộ việc xoá: hoặc xoá hết, hoặc không xoá gì (consumer thử lại). Gọi sang credential,
 * federation, session, device chỉ qua {@code api}.
 * TODO(mfa): xoá mfa_factor, mfa_recovery_code khi module mfa ghi dữ liệu. Thiết bị và khoá xoá sau khi thu hồi phiên
 * vì {@code DeviceApi.deleteAll} tách phiên khỏi thiết bị trước khi xoá (FK RESTRICT).
 * Device trust token ở Redis (module auth) không được xoá ở đây vì auth phụ thuộc account; token đó tự hết hạn và
 * vô dụng vì tài khoản DELETED không đăng nhập được.
 */
public class AccountErasureService implements AccountErasureApi {

    static final String REVOKE_REASON = "ACCOUNT_DELETED";

    private final UserAccountRepository repository;
    private final CredentialApi credentials;
    private final FederationApi federation;
    private final SessionApi sessions;
    private final DeviceApi devices;
    private final OutboxPort outbox;
    private final UnitOfWorkPort unitOfWork;
    private final Clock clock;

    public AccountErasureService(UserAccountRepository repository, CredentialApi credentials, FederationApi federation,
                                 SessionApi sessions, DeviceApi devices, OutboxPort outbox, UnitOfWorkPort unitOfWork,
                                 Clock clock) {
        this.repository = repository;
        this.credentials = credentials;
        this.federation = federation;
        this.sessions = sessions;
        this.devices = devices;
        this.outbox = outbox;
        this.unitOfWork = unitOfWork;
        this.clock = clock;
    }

    @Override
    public ErasureOutcome erase(UUID userId) {
        return unitOfWork.execute(() -> {
            UserAccount account = repository.findById(userId).orElse(null);
            if (account == null) {
                return ErasureOutcome.NOT_FOUND;
            }
            if (account.status() == AccountStatus.DELETED) {
                return ErasureOutcome.ALREADY_ERASED;
            }
            Instant now = clock.instant();
            account.anonymize(now);
            repository.save(account);
            credentials.deleteAll(userId);
            federation.unlinkAll(userId);
            sessions.revokeAll(userId, REVOKE_REASON);
            devices.deleteAll(userId);
            outbox.append(OutboxPort.OutboxMessage.of("UserAccount", userId.toString(), Topics.USER_ERASED,
                    "UserErased", new UserErasedPayload(userId, now)));
            return ErasureOutcome.ERASED;
        });
    }
}
