-- =====================================================================
-- ĐỀ XUẤT (chưa phải migration chính thức) cho module passenger (BC-08), schema passenger.
-- File repo khi chốt: db/migration/passenger/V<yyyyMMddHHmm>__passenger_add_consent_kyc.sql
-- DB instance: PG-CORE (cùng ticket-core). Dành cho chủ module passenger xem xét.
--
-- Mục đích: giải quyết 3 điểm lệch baseline ở phía passenger và chuẩn bị cho ví.
--   1. Consent: baseline chỉ có consent_version, consent_at. Không chứng minh được theo từng
--      mục đích và việc rút đồng ý. Thêm sổ cái consent_record chỉ ghi thêm.
--   2. Ngày sinh: 01 §13.4 yêu cầu mã hoá nhưng DDL để date thường. Quy tắc giá chỉ cần năm sinh
--      (BR-103, EP-03-F-002), nên tách birth_year (không mã hoá) và date_of_birth_enc.
--   3. KYC: thêm kyc_record riêng với thời hạn giữ riêng, vì hồ sơ nhận biết khách hàng của ví
--      phải giữ lâu hơn 12 tháng của passenger_document (Luật Phòng, chống rửa tiền 2022, Điều 38:
--      05 năm kể từ ngày kết thúc giao dịch hoặc đóng tài khoản. Pháp chế cần xác nhận).
--
-- Quy ước theo 02-DATABASE-DESIGN: bảng số ít snake_case, ULID uuid, master data int identity,
-- varchar + CHECK, tên constraint pk_/fk_/uq_/ck_, ON DELETE RESTRICT, COMMENT tiếng Việt.
-- Giả định đã có: passenger.passenger(id uuid) và platform.gen_uuid_v7().
-- =====================================================================

-- ---------------------------------------------------------------------
-- 1. CONSENT
-- ---------------------------------------------------------------------
CREATE TABLE passenger.consent_purpose (
    id             int          GENERATED ALWAYS AS IDENTITY,
    purpose_code   varchar(40)  NOT NULL,
    name_vi        varchar(150) NOT NULL,
    is_required    boolean      NOT NULL DEFAULT false,   -- bắt buộc để dùng dịch vụ (điều khoản, chính sách bảo mật)
    is_active      boolean      NOT NULL DEFAULT true,
    CONSTRAINT pk_consent_purpose PRIMARY KEY (id),
    CONSTRAINT uq_consent_purpose_purpose_code UNIQUE (purpose_code)
);
COMMENT ON TABLE passenger.consent_purpose IS 'Danh mục mục đích xử lý dữ liệu cần sự đồng ý (điều khoản, chính sách bảo mật, tiếp thị, chia sẻ đối tác, eKYC, điều khoản ví).';

CREATE TABLE passenger.consent_record (
    id             uuid         NOT NULL DEFAULT platform.gen_uuid_v7(),
    passenger_id   uuid         NOT NULL,
    purpose_id     int          NOT NULL,
    policy_version varchar(32)  NOT NULL,                  -- phiên bản văn bản người dùng đã thấy
    policy_hash    bytea,                                  -- SHA-256 nội dung văn bản, làm bằng chứng
    decision       varchar(16)  NOT NULL,
    channel_code   varchar(16)  NOT NULL,                  -- WEB, APP, POS, BOT, MOMO, GPBANK...
    session_ref    uuid,                                   -- sid của phiên lúc đồng ý, tra IP và thiết bị ở nơi khác
    evidence       jsonb        NOT NULL DEFAULT '{}'::jsonb,  -- deviceRef, hash của user agent... không chứa PII thô
    recorded_at    timestamptz  NOT NULL DEFAULT now(),
    CONSTRAINT pk_consent_record PRIMARY KEY (id),
    CONSTRAINT fk_consent_record_passenger FOREIGN KEY (passenger_id) REFERENCES passenger.passenger (id) ON DELETE RESTRICT,
    CONSTRAINT fk_consent_record_consent_purpose FOREIGN KEY (purpose_id) REFERENCES passenger.consent_purpose (id) ON DELETE RESTRICT,
    CONSTRAINT ck_consent_record_decision CHECK (decision IN ('GRANTED','WITHDRAWN'))
);
CREATE INDEX ix_consent_record_passenger_id_purpose_id ON passenger.consent_record (passenger_id, purpose_id, recorded_at DESC);
COMMENT ON TABLE passenger.consent_record IS 'Sổ cái đồng ý xử lý dữ liệu cá nhân, chỉ ghi thêm. Trạng thái hiện tại là dòng mới nhất theo từng mục đích. Giữ suốt vòng đời và 03 năm sau (NĐ13 Điều 11).';

-- Chặn sửa và xoá để sổ cái đủ giá trị chứng cứ. Xoá theo NĐ13 làm bằng ẩn danh hoá ở passenger, không sửa sổ cái.
CREATE FUNCTION passenger.fn_block_mutation() RETURNS trigger
LANGUAGE plpgsql AS $$
BEGIN
    RAISE EXCEPTION 'Bảng % chỉ cho ghi thêm', TG_TABLE_NAME USING ERRCODE = 'integrity_constraint_violation';
END;
$$;

CREATE TRIGGER trg_consent_record_append_only
    BEFORE UPDATE OR DELETE ON passenger.consent_record
    FOR EACH ROW EXECUTE FUNCTION passenger.fn_block_mutation();

CREATE VIEW passenger.v_consent_current AS
SELECT DISTINCT ON (passenger_id, purpose_id)
       passenger_id, purpose_id, policy_version, decision, recorded_at
FROM passenger.consent_record
ORDER BY passenger_id, purpose_id, recorded_at DESC, id DESC;
COMMENT ON VIEW passenger.v_consent_current IS 'Trạng thái đồng ý hiện tại theo từng mục đích (dòng mới nhất của sổ cái).';

-- ---------------------------------------------------------------------
-- 2. NGÀY SINH (mở rộng trước, thu hẹp sau)
--    Bước 1 (migration này): thêm cột mới, ứng dụng ghi cả hai.
--    Bước 2 (migration sau, sau khi backfill): xoá date_of_birth dạng rõ.
--      ALTER TABLE passenger.passenger DROP COLUMN date_of_birth;
-- ---------------------------------------------------------------------
ALTER TABLE passenger.passenger
    ADD COLUMN birth_year        smallint,
    ADD COLUMN date_of_birth_enc bytea,                    -- AES-256-GCM, chỉ lưu khi có nhu cầu nghiệp vụ
    ADD CONSTRAINT ck_passenger_birth_year CHECK (birth_year IS NULL OR birth_year BETWEEN 1900 AND 2100);
COMMENT ON COLUMN passenger.passenger.birth_year IS 'Năm sinh, đủ cho quy tắc giá theo độ tuổi (BR-103). Không mã hoá vì không đủ để định danh một mình.';

-- ---------------------------------------------------------------------
-- 3. KYC (cần khi làm ví). Chỉ ghi thêm. Trạng thái hiện tại là dòng mới nhất;
--    passenger.passenger.kyc_status là bản sao để lọc nhanh, do ứng dụng cập nhật.
-- ---------------------------------------------------------------------
CREATE TABLE passenger.kyc_record (
    id                uuid         NOT NULL DEFAULT platform.gen_uuid_v7(),
    passenger_id      uuid         NOT NULL,
    method            varchar(24)  NOT NULL,
    result            varchar(16)  NOT NULL,
    level_granted     varchar(4)   NOT NULL,                -- L0 chưa xác thực, L1 SĐT, L2 eKYC chip CCCD + khuôn mặt
    provider_code     varchar(24),                          -- nhà cung cấp eKYC hoặc VNeID
    provider_ref      varchar(100),                         -- mã tham chiếu phía nhà cung cấp
    cdd_snapshot_enc  bytea,                                -- AES-256-GCM: họ tên, ngày sinh, loại và số giấy tờ, địa chỉ, quốc tịch
    enc_key_version   smallint     NOT NULL DEFAULT 1,
    evidence_file_ref varchar(255),                         -- khoá đối tượng MinIO (ảnh giấy tờ, ảnh khuôn mặt), có chính sách giữ riêng
    verified_at       timestamptz  NOT NULL DEFAULT now(),
    expires_at        timestamptz,                          -- yêu cầu xác thực lại định kỳ nếu có
    retain_until      date,                                 -- NULL khi quan hệ còn hiệu lực. Job đặt khi đóng tài khoản (5 năm, pháp chế xác nhận)
    created_at        timestamptz  NOT NULL DEFAULT now(),
    CONSTRAINT pk_kyc_record PRIMARY KEY (id),
    CONSTRAINT fk_kyc_record_passenger FOREIGN KEY (passenger_id) REFERENCES passenger.passenger (id) ON DELETE RESTRICT,
    CONSTRAINT ck_kyc_record_method CHECK (method IN ('PHONE_OTP','VNEID','EKYC_CHIP_CCCD','IN_PERSON')),
    CONSTRAINT ck_kyc_record_result CHECK (result IN ('PASSED','FAILED','EXPIRED','REVOKED')),
    CONSTRAINT ck_kyc_record_level_granted CHECK (level_granted IN ('L0','L1','L2'))
);
CREATE INDEX ix_kyc_record_passenger_id ON passenger.kyc_record (passenger_id, verified_at DESC);
CREATE INDEX ix_kyc_record_retain_until ON passenger.kyc_record (retain_until) WHERE retain_until IS NOT NULL;

-- Chỉ ghi thêm, với hai ngoại lệ có kiểm soát: (1) job đóng tài khoản được đặt retain_until;
-- (2) chỉ được xoá dòng đã qua retain_until.
CREATE FUNCTION passenger.fn_kyc_record_guard() RETURNS trigger
LANGUAGE plpgsql AS $$
BEGIN
    IF TG_OP = 'DELETE' THEN
        IF OLD.retain_until IS NULL OR OLD.retain_until >= current_date THEN
            RAISE EXCEPTION 'kyc_record chưa hết thời hạn giữ' USING ERRCODE = 'integrity_constraint_violation';
        END IF;
        RETURN OLD;
    END IF;
    IF (to_jsonb(NEW) - 'retain_until') IS DISTINCT FROM (to_jsonb(OLD) - 'retain_until') THEN
        RAISE EXCEPTION 'kyc_record chỉ cho ghi thêm, chỉ retain_until được đặt sau' USING ERRCODE = 'integrity_constraint_violation';
    END IF;
    RETURN NEW;
END;
$$;

CREATE TRIGGER trg_kyc_record_guard
    BEFORE UPDATE OR DELETE ON passenger.kyc_record
    FOR EACH ROW EXECUTE FUNCTION passenger.fn_kyc_record_guard();
COMMENT ON TABLE passenger.kyc_record IS 'Kết quả xác minh danh tính (KYC/CDD), chỉ ghi thêm. Thời hạn giữ riêng, khác passenger_document: retain_until được đặt khi đóng tài khoản, chỉ xoá được dòng đã qua mốc này.';
