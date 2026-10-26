package vn.hsr.ticket.identity.session.domain;

import java.time.Duration;

/**
 * Giới hạn phiên theo realm (CLAUDE.md mục 5.3, 6): {@code maxActivePerUser} phiên còn hiệu lực (vượt thì thu hồi phiên
 * cũ nhất, lý do SESSION_LIMIT) và {@code idleTimeout} (null là không giới hạn; quá hạn không refresh thì thu hồi).
 */
public record SessionPolicy(int maxActivePerUser, Duration idleTimeout) {

    public SessionPolicy {
        if (maxActivePerUser < 1) {
            throw new IllegalArgumentException("maxActivePerUser phải >= 1");
        }
    }
}
