-- gen_uuid_v7() bản đầu gọi gen_random_bytes() của pgcrypto không kèm schema. Flyway chạy migration với
-- search_path = identity nên trên DB mới pgcrypto được cài vào schema identity, và lúc chạy hàm chỉ tìm thấy khi DB user
-- tên "identity" (khớp "$user"). Với user khác, mọi INSERT dùng id mặc định (outbox, federated_identity, ...) lỗi
-- "function gen_random_bytes(integer) does not exist".
-- Bản này không cần pgcrypto: lấy 10 byte ngẫu nhiên từ gen_random_uuid() (lõi PostgreSQL 13+, pg_catalog), bỏ các
-- byte chứa version/variant của UUIDv4 để giữ đủ độ ngẫu nhiên.
-- Trong môi trường thật, migration này thuộc đội Platform (xem V202610190001__platform_bootstrap.sql).

CREATE OR REPLACE FUNCTION platform.gen_uuid_v7() RETURNS uuid
LANGUAGE plpgsql PARALLEL SAFE AS $$
DECLARE
    unix_ms bigint := (extract(epoch FROM clock_timestamp()) * 1000)::bigint;
    v4 bytea := uuid_send(gen_random_uuid());
    -- Byte 6 (version) và 8 (variant) của UUIDv4 không ngẫu nhiên hoàn toàn: lấy byte 0-5 và 10-13.
    rnd bytea := substring(v4 FROM 1 FOR 6) || substring(v4 FROM 11 FOR 4);
    b bytea;
BEGIN
    b := set_byte(set_byte(set_byte(set_byte(set_byte(set_byte(
            '\x000000000000'::bytea,
            0, ((unix_ms >> 40) & 255)::int),
            1, ((unix_ms >> 32) & 255)::int),
            2, ((unix_ms >> 24) & 255)::int),
            3, ((unix_ms >> 16) & 255)::int),
            4, ((unix_ms >>  8) & 255)::int),
            5, ( unix_ms        & 255)::int);
    b := b || rnd;
    b := set_byte(b, 6, (get_byte(b, 6) & 15) | 112);
    b := set_byte(b, 8, (get_byte(b, 8) & 63) | 128);
    RETURN encode(b, 'hex')::uuid;
END $$;
