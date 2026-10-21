package vn.hsr.ticket.identity.account;

import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.assertThatThrownBy;

import org.junit.jupiter.api.Test;
import vn.hsr.ticket.identity.account.api.PhoneNumber;
import vn.hsr.ticket.identity.shared.kernel.DomainException;

class PhoneNumberTest {

    @Test
    void chuan_hoa_ve_e164() {
        assertThat(PhoneNumber.parse("0912 345 678").e164()).isEqualTo("+84912345678");
        assertThat(PhoneNumber.parse("84912345678").e164()).isEqualTo("+84912345678");
        assertThat(PhoneNumber.parse("+84-912-345-678").e164()).isEqualTo("+84912345678");
    }

    @Test
    void tu_choi_so_khong_hop_le() {
        assertThatThrownBy(() -> PhoneNumber.parse("012345")).isInstanceOf(DomainException.class);
        assertThatThrownBy(() -> PhoneNumber.parse("0212345678")).isInstanceOf(DomainException.class);
        assertThatThrownBy(() -> PhoneNumber.parse(null)).isInstanceOf(DomainException.class);
    }
}
