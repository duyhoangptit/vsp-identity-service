package vn.hsr.ticket.identity.flow;

import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.assertThatThrownBy;

import java.util.UUID;
import org.junit.jupiter.api.Test;
import vn.hsr.ticket.identity.account.api.ContactsAccessedPayload;
import vn.hsr.ticket.identity.auth.api.RegisterCommand;
import vn.hsr.ticket.identity.auth.api.RequestOtpCommand;
import vn.hsr.ticket.identity.shared.kernel.DomainException;
import vn.hsr.ticket.identity.shared.kernel.IdentityError;
import vn.hsr.ticket.identity.shared.kernel.Topics;
import vn.hsr.ticket.identity.support.Wiring;

class ContactsTest {

    private final Wiring w = new Wiring();

    private UUID register() {
        w.auth.requestLoginOtp(new RequestOtpCommand("CUSTOMER", "0912345678", "1.2.3.4"));
        return w.auth.register(new RegisterCommand("CUSTOMER", "0912345678", w.sender.lastCode, null, "APP", "dev-1",
                "1.2.3.4", "req-1", Wiring.requiredConsents())).userId();
    }

    @Test
    void passenger_lay_duoc_sdt_da_giai_ma_va_co_dau_vet_audit() {
        UUID userId = register();

        var contacts = w.accounts.contactsOf(userId, "passenger");

        assertThat(contacts.phone()).isEqualTo("+84912345678");
        assertThat(contacts.email()).isNull();
        var audit = w.outbox.messages.stream().filter(m -> m.topic().equals(Topics.CONTACTS_ACCESSED)).toList();
        assertThat(audit).hasSize(1);
        assertThat(audit.get(0).payload()).isInstanceOfSatisfying(ContactsAccessedPayload.class, p -> {
            assertThat(p.userId()).isEqualTo(userId);
            assertThat(p.caller()).isEqualTo("passenger");
        });
        assertThat(audit.get(0).payload().toString()).doesNotContain("912345678");
    }

    @Test
    void khong_co_tai_khoan_tra_not_found_va_khong_ghi_audit() {
        assertThatThrownBy(() -> w.accounts.contactsOf(UUID.randomUUID(), "passenger"))
                .isInstanceOfSatisfying(DomainException.class, e -> assertThat(e.error()).isEqualTo(IdentityError.NOT_FOUND));
        assertThat(w.outbox.count(Topics.CONTACTS_ACCESSED)).isZero();
    }

    @Test
    void khong_ghi_duoc_audit_thi_khong_tra_du_lieu() {
        UUID userId = register();
        w.outbox.failOn(Topics.CONTACTS_ACCESSED);

        assertThatThrownBy(() -> w.accounts.contactsOf(userId, "passenger")).isInstanceOf(IllegalStateException.class);
    }
}
