package com.vsp.identity.staffbroker.infrastructure.local;

import java.util.UUID;
import org.slf4j.Logger;
import org.slf4j.LoggerFactory;
import org.springframework.boot.ApplicationArguments;
import org.springframework.boot.ApplicationRunner;
import com.vsp.identity.account.api.AccountApi;
import com.vsp.identity.credential.api.CredentialApi;
import com.vsp.identity.credential.api.PasswordHash;
import com.vsp.identity.shared.port.UnitOfWorkPort;
import com.vsp.identity.staffbroker.api.StaffDirectoryApi;
import com.vsp.identity.staffbroker.domain.StaffProfileRepository;

/**
 * CHỈ máy dev (bean ở {@code IdentityBeans}, profile {@code local}, khi có {@code identity.seed.staff-admin.code}):
 * tạo một nhân viên đã kích hoạt và đặt mật khẩu để đăng nhập console không cần authentik. Chạy lại an toàn: nhân viên
 * đã có thì chỉ đặt lại mật khẩu. Vai trò {@code SYSTEM_ADMIN} gán bằng {@code deploy/local/enable-staff-password.sh}
 * (vai trò của {@code identity} luôn qua bốn mắt, người quản trị đầu tiên phải gán bằng SQL).
 */
public class LocalStaffAdminSeeder implements ApplicationRunner {

    private static final Logger LOG = LoggerFactory.getLogger(LocalStaffAdminSeeder.class);

    private final StaffProfileRepository profiles;
    private final StaffDirectoryApi directory;
    private final AccountApi accounts;
    private final CredentialApi credentials;
    private final UnitOfWorkPort unitOfWork;
    private final String code;
    private final String name;
    private final String password;

    public LocalStaffAdminSeeder(StaffProfileRepository profiles, StaffDirectoryApi directory, AccountApi accounts,
                                 CredentialApi credentials, UnitOfWorkPort unitOfWork) {
        this(profiles, directory, accounts, credentials, unitOfWork, null, null, null);
    }

    public LocalStaffAdminSeeder(StaffProfileRepository profiles, StaffDirectoryApi directory, AccountApi accounts,
                                 CredentialApi credentials, UnitOfWorkPort unitOfWork, String code, String name,
                                 String password) {
        this.profiles = profiles;
        this.directory = directory;
        this.accounts = accounts;
        this.credentials = credentials;
        this.unitOfWork = unitOfWork;
        this.code = code;
        this.name = name;
        this.password = password;
    }

    @Override
    public void run(ApplicationArguments args) {
        seed(code, name, password);
    }

    public void seed(String employeeCode, String displayName, String rawPassword) {
        String normalized = employeeCode.trim().toUpperCase(java.util.Locale.ROOT);
        PasswordHash hash = credentials.hash(rawPassword);
        UUID userId = profiles.findUserIdByEmployeeCode(normalized).orElseGet(() -> directory.provision(
                new StaffDirectoryApi.ProvisionStaffCommand(normalized, displayName, null, null)));
        unitOfWork.run(() -> {
            if (!accounts.findById(userId).orElseThrow().active()) {
                accounts.activateProvisioned(userId);
            }
            credentials.store(userId, hash);
        });
        LOG.info("Đã seed nhân viên admin local");
    }
}
