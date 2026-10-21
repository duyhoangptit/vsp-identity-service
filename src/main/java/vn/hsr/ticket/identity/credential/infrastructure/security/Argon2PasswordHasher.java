package vn.hsr.ticket.identity.credential.infrastructure.security;

import org.springframework.security.crypto.argon2.Argon2PasswordEncoder;
import vn.hsr.ticket.identity.credential.domain.PasswordHasherPort;

/**
 * Argon2id, tham số khởi điểm OWASP (m=19 MiB, t=2, p=1; CLAUDE.md mục 10.1). Cần benchmark trên phần cứng thật
 * rồi tăng {@link #PARAMS_VERSION}.
 */
public class Argon2PasswordHasher implements PasswordHasherPort {

    static final int PARAMS_VERSION = 1;

    private final Argon2PasswordEncoder encoder = new Argon2PasswordEncoder(16, 32, 1, 19 * 1024, 2);

    @Override
    public int currentParamsVersion() {
        return PARAMS_VERSION;
    }

    @Override
    public String hash(String rawPassword) {
        return encoder.encode(rawPassword);
    }

    @Override
    public boolean matches(String rawPassword, String encoded) {
        return encoder.matches(rawPassword, encoded);
    }
}
