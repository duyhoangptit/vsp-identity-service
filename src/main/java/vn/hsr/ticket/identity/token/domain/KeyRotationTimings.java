package vn.hsr.ticket.identity.token.domain;

import java.time.Duration;

/**
 * Mốc thời gian xoay khoá (CLAUDE.md mục 5.4).
 *
 * @param publishLead  khoá mới nằm trong JWKS bao lâu trước khi ký: TTL cache JWKS của gateway (10 phút) cộng chu kỳ
 *                     làm mới khoá trong mỗi pod, để không gateway nào gặp token ký bằng khoá nó chưa biết
 * @param verifyTail   khoá cũ còn trong JWKS bao lâu sau lần ký cuối: TTL access token (15 phút) + cache JWKS (10 phút)
 *                     + chu kỳ làm mới trong pod (pod chưa làm mới vẫn ký bằng khoá cũ thêm tối đa chừng đó)
 * @param rotateEvery  khoá ACTIVE quá tuổi này thì job tự xoay
 */
public record KeyRotationTimings(Duration publishLead, Duration verifyTail, Duration rotateEvery) {

    public static KeyRotationTimings of(Duration podRefresh, Duration rotateEvery) {
        return new KeyRotationTimings(Duration.ofMinutes(10).plus(podRefresh),
                Duration.ofMinutes(25).plus(podRefresh), rotateEvery);
    }
}
