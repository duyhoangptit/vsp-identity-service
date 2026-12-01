package com.vsp.identity.flow;

import static org.assertj.core.api.Assertions.assertThat;
import static org.mockito.Mockito.mock;

import java.util.ArrayList;
import java.util.List;
import java.util.UUID;
import org.junit.jupiter.api.Test;
import com.vsp.identity.staffbroker.infrastructure.local.LocalStaffAdminSeeder;
import com.vsp.identity.federation.api.FederationApi;
import com.vsp.identity.rbac.api.RbacApi;
import com.vsp.identity.staffbroker.application.StaffDirectoryService;
import com.vsp.identity.staffbroker.domain.StaffProfile;
import com.vsp.identity.support.Fakes;
import com.vsp.identity.support.Wiring;

class LocalStaffAdminSeederTest {

    private static final String TENANT = "STAFF";

    private final Wiring w = new Wiring();
    private final List<StaffProfile> rows = new ArrayList<>();
    private final Fakes.MemoryStaffProfiles profiles = new Fakes.MemoryStaffProfiles(rows);
    private final StaffDirectoryService directory = new StaffDirectoryService(TENANT, profiles, w.accounts,
            mock(RbacApi.class), mock(FederationApi.class), new Fakes.HmacCipher(), new Fakes.MemoryStaffRefs(),
            w.outbox, w.uow, w.clock);
    private final LocalStaffAdminSeeder seeder = new LocalStaffAdminSeeder(profiles, directory, w.accounts,
            w.credentials, w.uow);

    @Test
    void seed_tao_nhan_vien_kich_hoat_va_dat_mat_khau() {
        seeder.seed("admin01", "Quản trị local", "Mat-khau-dai-10");

        UUID userId = profiles.findUserIdByEmployeeCode("ADMIN01").orElseThrow();
        assertThat(w.accounts.findById(userId).orElseThrow().active()).isTrue();
        assertThat(w.credentials.verify(userId, "Mat-khau-dai-10")).isTrue();
    }

    @Test
    void seed_chay_lai_khong_tao_trung() {
        seeder.seed("ADMIN01", "Quản trị local", "Mat-khau-dai-10");
        seeder.seed("ADMIN01", "Quản trị local", "Mat-khau-moi-22");

        assertThat(rows).hasSize(1);
        UUID userId = rows.getFirst().userId();
        assertThat(w.credentials.verify(userId, "Mat-khau-moi-22")).isTrue();
        assertThat(w.credentials.verify(userId, "Mat-khau-dai-10")).isFalse();
    }
}
