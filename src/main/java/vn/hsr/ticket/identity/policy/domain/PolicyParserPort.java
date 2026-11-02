package vn.hsr.ticket.identity.policy.domain;

import vn.hsr.ticket.identity.policy.api.TenantPolicy;

/** Đọc YAML policy (CLAUDE.md mục 6), trường thiếu lấy từ {@code base}. */
public interface PolicyParserPort {

    /** @throws PolicyFormatException khi YAML sai cú pháp, sai kiểu hoặc giá trị ngoài miền cho phép */
    TenantPolicy parse(String yaml, int version, TenantPolicy base);
}
