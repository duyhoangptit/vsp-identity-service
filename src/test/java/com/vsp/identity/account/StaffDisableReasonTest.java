package com.vsp.identity.account;

import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.assertThatThrownBy;

import org.junit.jupiter.api.Test;
import com.vsp.identity.account.api.StaffDisableReason;
import com.vsp.identity.shared.kernel.DomainException;
import com.vsp.identity.shared.kernel.IdentityError;

class StaffDisableReasonTest {

    @Test
    void ma_hop_le() {
        assertThat(StaffDisableReason.parseSelectable("RESIGNED")).isEqualTo(StaffDisableReason.RESIGNED);
        assertThat(StaffDisableReason.parseSelectable("OTHER")).isEqualTo(StaffDisableReason.OTHER);
        assertThat(StaffDisableReason.OTHER.requiresNote()).isTrue();
        assertThat(StaffDisableReason.RESIGNED.requiresNote()).isFalse();
    }

    @Test
    void ma_he_thong_khong_chon_duoc() {
        for (String code : new String[] {"INACTIVE", "IDP_DEACTIVATED"}) {
            assertThatThrownBy(() -> StaffDisableReason.parseSelectable(code)).isInstanceOfSatisfying(
                    DomainException.class, e -> assertThat(e.error()).isEqualTo(IdentityError.VALIDATION_FAILED));
        }
    }

    @Test
    void ma_la_bi_tu_choi() {
        assertThatThrownBy(() -> StaffDisableReason.parseSelectable("NGHI_VIEC")).isInstanceOfSatisfying(
                DomainException.class, e -> assertThat(e.error()).isEqualTo(IdentityError.VALIDATION_FAILED));
    }
}
