package vn.hsr.ticket.identity.credential.infrastructure;

import static org.assertj.core.api.Assertions.assertThat;

import org.junit.jupiter.api.Test;
import vn.hsr.ticket.identity.credential.infrastructure.security.Argon2PasswordHasher;

class Argon2PasswordHasherTest {

    private final Argon2PasswordHasher hasher = new Argon2PasswordHasher();

    @Test
    void bam_argon2id_va_doi_chieu_dung_sai() {
        String encoded = hasher.hash("Mat-khau-dai-1");

        assertThat(encoded).startsWith("$argon2id$").contains("m=19456,t=2,p=1");
        assertThat(hasher.matches("Mat-khau-dai-1", encoded)).isTrue();
        assertThat(hasher.matches("mat-khau-dai-1", encoded)).isFalse();
        assertThat(hasher.hash("Mat-khau-dai-1")).isNotEqualTo(encoded);
    }
}
