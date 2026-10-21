package vn.hsr.ticket.identity.credential.domain;

/** Băm mật khẩu. Adapter dùng Argon2id; chuỗi mã hoá chứa salt và tham số. */
public interface PasswordHasherPort {

    /** Tăng khi nâng tham số băm; đăng nhập sẽ băm lại các bản ghi có phiên bản thấp hơn. */
    int currentParamsVersion();

    String hash(String rawPassword);

    boolean matches(String rawPassword, String encoded);
}
