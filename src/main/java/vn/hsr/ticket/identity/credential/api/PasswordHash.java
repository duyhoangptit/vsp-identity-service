package vn.hsr.ticket.identity.credential.api;

/** Mật khẩu đã băm, chưa lưu. Tách băm (tốn CPU) khỏi transaction DB. Không in ra log. */
public record PasswordHash(String encoded, int paramsVersion) {

    @Override
    public String toString() {
        return "PasswordHash[paramsVersion=" + paramsVersion + "]";
    }
}
