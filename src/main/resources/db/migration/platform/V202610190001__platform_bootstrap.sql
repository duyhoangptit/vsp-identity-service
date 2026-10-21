-- Hạ tầng dùng chung theo 02-DATABASE-DESIGN §4.1: schema platform, gen_uuid_v7, outbox.
-- Trong môi trường thật, migration này thuộc đội Platform (chạy riêng, lịch sử riêng).
-- Ở đây đặt kèm để chạy local và Testcontainers. Phân vùng ngày của outbox do job-service quản lý;
-- local chỉ có partition DEFAULT.

CREATE EXTENSION IF NOT EXISTS pgcrypto;
CREATE SCHEMA IF NOT EXISTS platform;

CREATE OR REPLACE FUNCTION platform.gen_uuid_v7() RETURNS uuid
LANGUAGE plpgsql PARALLEL SAFE AS $$
DECLARE
    unix_ms bigint := (extract(epoch FROM clock_timestamp()) * 1000)::bigint;
    rnd bytea := gen_random_bytes(10);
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

CREATE TABLE platform.outbox (
    id               uuid         NOT NULL DEFAULT platform.gen_uuid_v7(),
    created_at       timestamptz  NOT NULL DEFAULT now(),
    aggregate_type   varchar(64)  NOT NULL,
    aggregate_id     varchar(64)  NOT NULL,
    event_type       varchar(96)  NOT NULL,
    event_version    smallint     NOT NULL DEFAULT 1,
    topic            varchar(128) NOT NULL,
    partition_key    varchar(128) NOT NULL,
    headers          jsonb        NOT NULL DEFAULT '{}'::jsonb,
    payload          jsonb        NOT NULL,
    correlation_id   varchar(64)  NOT NULL,
    causation_id     varchar(64)  NULL,
    trace_id         varchar(64)  NULL,
    status           varchar(16)  NOT NULL DEFAULT 'PENDING',
    attempt_count    smallint     NOT NULL DEFAULT 0,
    next_attempt_at  timestamptz  NULL,
    published_at     timestamptz  NULL,
    last_error       text         NULL,
    CONSTRAINT pk_outbox PRIMARY KEY (id, created_at),
    CONSTRAINT ck_outbox_status CHECK (status IN ('PENDING','PUBLISHING','PUBLISHED','FAILED','DEAD')),
    CONSTRAINT ck_outbox_topic  CHECK (topic ~ '^[a-z0-9]+\.[a-z0-9_]+\.[a-z0-9_]+\.v[0-9]+$'),
    CONSTRAINT ck_outbox_attempt CHECK (attempt_count >= 0 AND attempt_count <= 50)
) PARTITION BY RANGE (created_at);

CREATE TABLE platform.outbox_default PARTITION OF platform.outbox DEFAULT;

CREATE INDEX ix_outbox_pending ON platform.outbox (created_at, id) WHERE status IN ('PENDING','FAILED');
CREATE INDEX ix_outbox_retry ON platform.outbox (next_attempt_at) WHERE status = 'FAILED';
CREATE INDEX ix_outbox_aggregate ON platform.outbox (aggregate_type, aggregate_id, created_at);

COMMENT ON TABLE platform.outbox IS 'Transactional outbox (ADR-05): ghi cùng transaction nghiệp vụ, relay đẩy sang Kafka';
