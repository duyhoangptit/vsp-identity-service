package vn.hsr.ticket.identity.account.infrastructure.persistence;

import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.assertThatThrownBy;
import static org.mockito.ArgumentMatchers.any;
import static org.mockito.ArgumentMatchers.anyString;
import static org.mockito.Mockito.mock;
import static org.mockito.Mockito.when;

import java.time.Instant;
import java.util.UUID;
import org.junit.jupiter.api.Test;
import org.springframework.dao.DuplicateKeyException;
import org.springframework.jdbc.core.simple.JdbcClient;
import vn.hsr.ticket.identity.account.domain.UserAccount;
import vn.hsr.ticket.identity.account.domain.UserIdentifier;
import vn.hsr.ticket.identity.shared.kernel.DomainException;
import vn.hsr.ticket.identity.shared.kernel.IdentityError;

class JdbcUserAccountRepositoryTest {

    private final JdbcClient jdbc = mock(JdbcClient.class);
    private final JdbcClient.StatementSpec spec = mock(JdbcClient.StatementSpec.class);
    private final JdbcUserAccountRepository repository = new JdbcUserAccountRepository(jdbc);

    @SuppressWarnings("unchecked")
    JdbcUserAccountRepositoryTest() {
        JdbcClient.MappedQuerySpec<Long> count = mock(JdbcClient.MappedQuerySpec.class);
        when(jdbc.sql(anyString())).thenReturn(spec);
        when(spec.param(anyString(), any())).thenReturn(spec);
        when(spec.query(Long.class)).thenReturn(count);
        when(count.single()).thenReturn(0L);
    }

    private UserAccount newAccount() {
        Instant now = Instant.parse("2026-10-20T00:00:00Z");
        UserIdentifier phone = UserIdentifier.verified(UUID.randomUUID(),
                vn.hsr.ticket.identity.account.domain.IdentifierType.PHONE, new byte[] {1}, new byte[] {2}, 1, true,
                now);
        return UserAccount.registerWithVerifiedPhone(UUID.randomUUID(), 1, phone, now);
    }

    @Test
    void trung_so_dien_thoai_do_race_tra_identifier_exists_thay_vi_loi_ha_tang() {
        when(spec.update())
                .thenReturn(0)
                .thenThrow(new DuplicateKeyException("duplicate key value violates unique constraint "
                        + "\"uq_user_identifier_value\""));
        assertThatThrownBy(() -> repository.save(newAccount())).isInstanceOfSatisfying(DomainException.class,
                e -> assertThat(e.error()).isEqualTo(IdentityError.IDENTIFIER_EXISTS));
    }

    @Test
    void loi_trung_khoa_khac_van_duoc_nem_lai_nguyen_ban() {
        when(spec.update())
                .thenReturn(0)
                .thenThrow(new DuplicateKeyException("duplicate key value violates unique constraint \"pk_other\""));
        assertThatThrownBy(() -> repository.save(newAccount())).isInstanceOf(DuplicateKeyException.class);
    }
}
