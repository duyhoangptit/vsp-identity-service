-- =====================================================================
-- File repo (migration TƯƠNG LAI, chưa chạy ở MVP):
--   db/migration/identity/V<yyyyMMddHHmm>__identity_add_payment_pin.sql
-- Module: identity (BC-16 IAM) | DB instance: PG-IDENTITY
--
-- Mục đích: chuẩn bị cho giai đoạn ví và nguồn tiền (xem wallet-payment-readiness.md).
-- Chỉ thêm khi có quyết định làm ví. Khoá gắn thiết bị dùng để ký giao dịch đã có sẵn ở
-- identity.credential_key (key_kind = DEVICE_KEY), không cần thêm bảng.
--
-- Nguyên tắc: identity chỉ xác thực "người này có đang cầm đúng thiết bị và biết đúng PIN không".
-- Số dư, hạn mức, mức KYC, quyết định cho phép giao dịch thuộc service ví và payment.
-- =====================================================================

CREATE TABLE identity.credential_pin (
    user_id         uuid         NOT NULL,
    pin_hash        varchar(255) NOT NULL,      -- Argon2id( HMAC-SHA256(pepper, pin) ). Pepper lấy từ Vault
    params_version  smallint     NOT NULL,
    pepper_version  smallint     NOT NULL,
    status          varchar(16)  NOT NULL DEFAULT 'ACTIVE',
    locked_until    timestamptz,                -- bộ đếm sai nằm ở Redis, mốc khoá bền vững ghi ở đây
    created_at      timestamptz  NOT NULL DEFAULT now(),
    changed_at      timestamptz  NOT NULL DEFAULT now(),
    CONSTRAINT pk_credential_pin PRIMARY KEY (user_id),
    CONSTRAINT fk_credential_pin_user_account FOREIGN KEY (user_id) REFERENCES identity.user_account (id) ON DELETE RESTRICT,
    CONSTRAINT ck_credential_pin_status CHECK (status IN ('ACTIVE','LOCKED','RESET_REQUIRED'))
);
COMMENT ON TABLE identity.credential_pin IS 'PIN thanh toán 6 số của khách. Chỉ dùng để xác nhận giao dịch tiền và thao tác nhạy cảm, không dùng để đăng nhập. PIN có không gian nhỏ nên bắt buộc giới hạn số lần sai (Redis) và khoá; hash có pepper ở Vault để lộ DB không đủ dò ngược.';
