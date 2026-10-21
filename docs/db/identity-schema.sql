-- =====================================================================
-- File repo: db/migration/identity/V202610192100__identity_init_model.sql
-- Module: identity (BC-16 IAM) | DB instance: PG-IDENTITY | PostgreSQL 17
-- Phiên bản 0.2 (2026-10-19): identity-service xây mới (đóng D-1). Thêm staff_profile.
--   Họ tên, ngày sinh, CCCD, consent, KYC của khách KHÔNG nằm ở đây: thuộc passenger (BC-08).
--   Phần chuẩn bị cho ví (PIN thanh toán) tách sang migration riêng:
--   identity-schema-wallet-ready.sql, chưa chạy ở MVP.
--
-- Tuân thủ 02-DATABASE-DESIGN:
--   * Schema = tên module (identity). Bảng số ít, snake_case. Cột thời gian *_at timestamptz.
--   * PK nghiệp vụ: ULID lưu kiểu uuid (app sinh, DEFAULT dự phòng gen_uuid_v7).
--     PK master data ít dòng, tần suất tra cứu cao: int GENERATED ALWAYS AS IDENTITY.
--   * Không dùng PostgreSQL ENUM: varchar + CHECK. Tên constraint: pk_/fk_/uq_/ck_.
--   * FK trong cùng BC: <bảng>_id. FK chéo BC: <x>_ref. Chỉ ON DELETE RESTRICT (P-04).
--   * Boolean: is_*/has_*. Mọi bảng có COMMENT ON TABLE tiếng Việt (P-08).
--   * PII (email, SĐT): mã hoá cột AES-256-GCM (*_enc) + blind index HMAC-SHA256 (*_hash).
--   * Không lưu secret ở đây: refresh token, OTP, challenge nằm ở Redis.
--
-- Yêu cầu có trước trong PG-IDENTITY (tạo bằng migration platform riêng, theo baseline §4.1):
--   schema platform, hàm platform.gen_uuid_v7(), bảng platform.outbox.
-- Audit không lưu trong PG-IDENTITY: sự kiện đi qua platform.outbox -> Kafka -> BC-21 audit.
-- =====================================================================

CREATE SCHEMA IF NOT EXISTS identity;

-- ---------------------------------------------------------------------
-- 1. TENANT, KHOÁ KÝ, POLICY, IDP
-- ---------------------------------------------------------------------
CREATE TABLE identity.tenant (
    id           int          GENERATED ALWAYS AS IDENTITY,
    tenant_code  varchar(32)  NOT NULL,
    realm_type   varchar(16)  NOT NULL,
    issuer       varchar(255) NOT NULL,
    status       varchar(16)  NOT NULL DEFAULT 'ACTIVE',
    created_at   timestamptz  NOT NULL DEFAULT now(),
    updated_at   timestamptz  NOT NULL DEFAULT now(),
    version      bigint       NOT NULL DEFAULT 0,
    CONSTRAINT pk_tenant PRIMARY KEY (id),
    CONSTRAINT uq_tenant_tenant_code UNIQUE (tenant_code),
    CONSTRAINT uq_tenant_issuer UNIQUE (issuer),
    CONSTRAINT ck_tenant_realm_type CHECK (realm_type IN ('STAFF','CUSTOMER','ADVERTISER')),
    CONSTRAINT ck_tenant_status CHECK (status IN ('ACTIVE','SUSPENDED'))
);
COMMENT ON TABLE identity.tenant IS 'Realm/tenant. Mỗi realm (nhân viên, khách hàng) có issuer và khoá ký JWT riêng.';

CREATE TABLE identity.signing_key (
    id               int          GENERATED ALWAYS AS IDENTITY,
    tenant_id        int          NOT NULL,
    kid              varchar(64)  NOT NULL,
    alg              varchar(8)   NOT NULL DEFAULT 'ES256',
    public_key_pem   text         NOT NULL,
    private_key_ref  varchar(255) NOT NULL,   -- tham chiếu Vault, KHÔNG lưu private key
    status           varchar(16)  NOT NULL,
    publish_at       timestamptz  NOT NULL,   -- thời điểm đưa vào JWKS
    sign_from_at     timestamptz,             -- bắt đầu dùng để ký (>= publish_at + 10 phút JWKS cache)
    sign_until_at    timestamptz,
    retire_at        timestamptz,             -- gỡ khỏi JWKS (>= sign_until_at + 15 phút TTL token + 10 phút cache)
    created_at       timestamptz  NOT NULL DEFAULT now(),
    CONSTRAINT pk_signing_key PRIMARY KEY (id),
    CONSTRAINT fk_signing_key_tenant FOREIGN KEY (tenant_id) REFERENCES identity.tenant (id) ON DELETE RESTRICT,
    CONSTRAINT uq_signing_key_tenant_id_kid UNIQUE (tenant_id, kid),
    CONSTRAINT ck_signing_key_alg CHECK (alg IN ('ES256','EdDSA')),
    CONSTRAINT ck_signing_key_status CHECK (status IN ('PENDING','ACTIVE','VERIFY_ONLY','RETIRED'))
);
CREATE UNIQUE INDEX uq_signing_key_tenant_id_active ON identity.signing_key (tenant_id) WHERE status = 'ACTIVE';
COMMENT ON TABLE identity.signing_key IS 'Khoá ký JWT theo tenant. Vòng đời PENDING -> ACTIVE -> VERIFY_ONLY -> RETIRED để xoay khoá không làm hỏng token đang sống.';

CREATE TABLE identity.tenant_policy (
    id                  int          GENERATED ALWAYS AS IDENTITY,
    tenant_id           int          NOT NULL,
    version             int          NOT NULL,
    policy_yaml         text         NOT NULL,
    status              varchar(16)  NOT NULL,
    effective_from      timestamptz,
    created_by_user_id  uuid,
    created_at          timestamptz  NOT NULL DEFAULT now(),
    CONSTRAINT pk_tenant_policy PRIMARY KEY (id),
    CONSTRAINT fk_tenant_policy_tenant FOREIGN KEY (tenant_id) REFERENCES identity.tenant (id) ON DELETE RESTRICT,
    CONSTRAINT uq_tenant_policy_tenant_id_version UNIQUE (tenant_id, version),
    CONSTRAINT ck_tenant_policy_status CHECK (status IN ('DRAFT','ACTIVE','ARCHIVED'))
);
CREATE UNIQUE INDEX uq_tenant_policy_tenant_id_active ON identity.tenant_policy (tenant_id) WHERE status = 'ACTIVE';
COMMENT ON TABLE identity.tenant_policy IS 'Policy xác thực dạng YAML theo tenant, có version. Policy engine nạp bản ACTIVE và cache Caffeine.';

CREATE TABLE identity.idp_config (
    id                 int          GENERATED ALWAYS AS IDENTITY,
    tenant_id          int          NOT NULL,
    provider_code      varchar(24)  NOT NULL,
    channel_code       varchar(16),              -- chỉ dùng cho PARTNER_OIDC (MOMO, GPBANK, ...)
    client_id          varchar(255) NOT NULL,
    client_secret_ref  varchar(255),             -- tham chiếu Vault
    issuer_url         varchar(255) NOT NULL,
    scopes             text[]       NOT NULL DEFAULT '{}',
    attribute_mapping  jsonb        NOT NULL DEFAULT '{}'::jsonb,
    is_enabled         boolean      NOT NULL DEFAULT true,
    created_at         timestamptz  NOT NULL DEFAULT now(),
    updated_at         timestamptz  NOT NULL DEFAULT now(),
    CONSTRAINT pk_idp_config PRIMARY KEY (id),
    CONSTRAINT fk_idp_config_tenant FOREIGN KEY (tenant_id) REFERENCES identity.tenant (id) ON DELETE RESTRICT,
    CONSTRAINT ck_idp_config_provider_code CHECK (provider_code IN
        ('GOOGLE','FACEBOOK','APPLE','VNEID','AUTHENTIK','PARTNER_OIDC'))
);
CREATE UNIQUE INDEX uq_idp_config_tenant_id_provider ON identity.idp_config (tenant_id, provider_code, COALESCE(channel_code, ''));
COMMENT ON TABLE identity.idp_config IS 'Cấu hình IdP bên ngoài theo tenant (Google, Facebook, Apple, VNeID, authentik, OIDC của đối tác). Secret chỉ lưu tham chiếu Vault.';

-- ---------------------------------------------------------------------
-- 2. NGƯỜI DÙNG (bảng hot, giữ hẹp). Hồ sơ hành khách và consent thuộc BC-08, không lưu ở đây.
--    passenger.passenger giữ user_ref = identity.user_account.id. JWT sub = user_account.id.
-- ---------------------------------------------------------------------
CREATE TABLE identity.user_account (
    id               uuid         NOT NULL DEFAULT platform.gen_uuid_v7(),
    tenant_id        int          NOT NULL,
    status           varchar(16)  NOT NULL DEFAULT 'PENDING',
    disabled_reason  varchar(64),
    last_login_at    timestamptz,               -- chỉ cập nhật khi cũ hơn 1 giờ (tránh write amplification)
    created_at       timestamptz  NOT NULL DEFAULT now(),
    updated_at       timestamptz  NOT NULL DEFAULT now(),
    deleted_at       timestamptz,
    version          bigint       NOT NULL DEFAULT 0,
    CONSTRAINT pk_user_account PRIMARY KEY (id),
    CONSTRAINT fk_user_account_tenant FOREIGN KEY (tenant_id) REFERENCES identity.tenant (id) ON DELETE RESTRICT,
    CONSTRAINT ck_user_account_status CHECK (status IN ('PENDING','ACTIVE','LOCKED','DISABLED','DELETED'))
) WITH (fillfactor = 80);
CREATE INDEX ix_user_account_tenant_id_status ON identity.user_account (tenant_id, status);
CREATE INDEX ix_user_account_last_login_at_active ON identity.user_account (last_login_at) WHERE status = 'ACTIVE';  -- job vô hiệu tài khoản không hoạt động 90 ngày
COMMENT ON TABLE identity.user_account IS 'Tài khoản đăng nhập (khách hàng và nhân viên). Chỉ chứa trạng thái, không chứa hồ sơ cá nhân.';

CREATE TABLE identity.user_identifier (
    id               uuid         NOT NULL DEFAULT platform.gen_uuid_v7(),
    tenant_id        int          NOT NULL,
    user_id          uuid         NOT NULL,
    identifier_type  varchar(16)  NOT NULL,
    value_hash       bytea,                      -- HMAC-SHA256(normalize(value), indexKey). NULL sau khi ẩn danh hoá
    value_enc        bytea,                      -- AES-256-GCM. NULL sau khi ẩn danh hoá
    enc_key_version  smallint     NOT NULL DEFAULT 1,
    is_primary       boolean      NOT NULL DEFAULT false,
    verified_at      timestamptz,
    created_at       timestamptz  NOT NULL DEFAULT now(),
    deleted_at       timestamptz,
    CONSTRAINT pk_user_identifier PRIMARY KEY (id),
    CONSTRAINT fk_user_identifier_tenant FOREIGN KEY (tenant_id) REFERENCES identity.tenant (id) ON DELETE RESTRICT,
    CONSTRAINT fk_user_identifier_user_account FOREIGN KEY (user_id) REFERENCES identity.user_account (id) ON DELETE RESTRICT,
    CONSTRAINT ck_user_identifier_type CHECK (identifier_type IN ('EMAIL','PHONE','USERNAME'))
);
CREATE UNIQUE INDEX uq_user_identifier_value ON identity.user_identifier (tenant_id, identifier_type, value_hash) WHERE value_hash IS NOT NULL;
CREATE INDEX ix_user_identifier_user_id ON identity.user_identifier (user_id);
COMMENT ON TABLE identity.user_identifier IS 'Định danh đăng nhập (email, số điện thoại, username). Tra cứu bằng blind index, hiển thị bằng bản mã hoá. Khách: SĐT đã xác thực OTP là định danh chính (BR-099).';

-- Hồ sơ tối thiểu của NHÂN VIÊN. Nguồn sự thật là authentik; bảng này là bản sao để màn quản trị hiển thị
-- và tìm kiếm, được ghi đè mỗi lần SSO. Khách hàng không có dòng ở đây (hồ sơ khách thuộc passenger).
CREATE TABLE identity.staff_profile (
    user_id              uuid         NOT NULL,
    employee_code        varchar(32),
    display_name_enc     bytea        NOT NULL,       -- AES-256-GCM
    display_name_search  varchar(150) NOT NULL,       -- chữ thường, không dấu, chỉ để tìm kiếm ở màn quản trị
    enc_key_version      smallint     NOT NULL DEFAULT 1,
    department_code      varchar(32),
    synced_at            timestamptz  NOT NULL DEFAULT now(),
    CONSTRAINT pk_staff_profile PRIMARY KEY (user_id),
    CONSTRAINT fk_staff_profile_user_account FOREIGN KEY (user_id) REFERENCES identity.user_account (id) ON DELETE RESTRICT
);
CREATE UNIQUE INDEX uq_staff_profile_employee_code ON identity.staff_profile (employee_code) WHERE employee_code IS NOT NULL;
CREATE INDEX ix_staff_profile_display_name_search ON identity.staff_profile (display_name_search varchar_pattern_ops);
COMMENT ON TABLE identity.staff_profile IS 'Bản sao tối thiểu hồ sơ nhân viên từ authentik (mã nhân viên, tên hiển thị, phòng ban). Nguồn sự thật là IdP, ghi đè mỗi lần SSO.';

-- ---------------------------------------------------------------------
-- 3. CREDENTIAL, FEDERATION, MFA, THIẾT BỊ
-- ---------------------------------------------------------------------
CREATE TABLE identity.credential_password (
    user_id             uuid         NOT NULL,
    password_hash       varchar(255) NOT NULL,   -- chuỗi encoded Argon2id (gồm salt và tham số)
    algo                varchar(16)  NOT NULL DEFAULT 'ARGON2ID',
    params_version      smallint     NOT NULL,   -- rehash khi login nếu thấp hơn policy
    is_change_required  boolean      NOT NULL DEFAULT false,
    changed_at          timestamptz  NOT NULL DEFAULT now(),
    CONSTRAINT pk_credential_password PRIMARY KEY (user_id),
    CONSTRAINT fk_credential_password_user_account FOREIGN KEY (user_id) REFERENCES identity.user_account (id) ON DELETE RESTRICT,
    CONSTRAINT ck_credential_password_algo CHECK (algo IN ('ARGON2ID'))
);
COMMENT ON TABLE identity.credential_password IS 'Mật khẩu đã băm Argon2id. Nhân viên đăng nhập SSO nên không có dòng ở đây.';

CREATE TABLE identity.federated_identity (
    id                         uuid         NOT NULL DEFAULT platform.gen_uuid_v7(),
    tenant_id                  int          NOT NULL,
    user_id                    uuid         NOT NULL,
    provider_code              varchar(24)  NOT NULL,
    issuer                     varchar(255) NOT NULL,
    provider_subject           varchar(255) NOT NULL,
    is_email_verified_by_idp   boolean      NOT NULL DEFAULT false,
    linked_at                  timestamptz  NOT NULL DEFAULT now(),
    last_login_at              timestamptz,
    CONSTRAINT pk_federated_identity PRIMARY KEY (id),
    CONSTRAINT fk_federated_identity_tenant FOREIGN KEY (tenant_id) REFERENCES identity.tenant (id) ON DELETE RESTRICT,
    CONSTRAINT fk_federated_identity_user_account FOREIGN KEY (user_id) REFERENCES identity.user_account (id) ON DELETE RESTRICT,
    CONSTRAINT uq_federated_identity_subject UNIQUE (tenant_id, provider_code, issuer, provider_subject),
    CONSTRAINT ck_federated_identity_provider_code CHECK (provider_code IN
        ('GOOGLE','FACEBOOK','APPLE','VNEID','AUTHENTIK','PARTNER_OIDC'))
);
CREATE INDEX ix_federated_identity_user_id ON identity.federated_identity (user_id);
COMMENT ON TABLE identity.federated_identity IS 'Liên kết tài khoản với IdP ngoài. Chỉ tự động liên kết khi email đã được xác thực ở cả hai phía.';

CREATE TABLE identity.mfa_factor (
    id               uuid         NOT NULL DEFAULT platform.gen_uuid_v7(),
    tenant_id        int          NOT NULL,
    user_id          uuid         NOT NULL,
    factor_type      varchar(16)  NOT NULL,
    identifier_id    uuid,                        -- SMS, EMAIL trỏ tới định danh đã xác thực
    totp_secret_enc  bytea,
    status           varchar(16)  NOT NULL,
    verified_at      timestamptz,
    last_used_at     timestamptz,
    created_at       timestamptz  NOT NULL DEFAULT now(),
    CONSTRAINT pk_mfa_factor PRIMARY KEY (id),
    CONSTRAINT fk_mfa_factor_tenant FOREIGN KEY (tenant_id) REFERENCES identity.tenant (id) ON DELETE RESTRICT,
    CONSTRAINT fk_mfa_factor_user_account FOREIGN KEY (user_id) REFERENCES identity.user_account (id) ON DELETE RESTRICT,
    CONSTRAINT fk_mfa_factor_user_identifier FOREIGN KEY (identifier_id) REFERENCES identity.user_identifier (id) ON DELETE RESTRICT,
    CONSTRAINT ck_mfa_factor_type CHECK (factor_type IN ('SMS','EMAIL','TOTP')),
    CONSTRAINT ck_mfa_factor_status CHECK (status IN ('PENDING','ACTIVE','REVOKED'))
);
CREATE INDEX ix_mfa_factor_user_id_active ON identity.mfa_factor (user_id) WHERE status = 'ACTIVE';
COMMENT ON TABLE identity.mfa_factor IS 'Yếu tố MFA của khách hàng (SMS, email, TOTP). Passkey và device key nằm ở credential_key. Nhân viên dùng MFA của authentik.';

CREATE TABLE identity.mfa_recovery_code (
    id          uuid         NOT NULL DEFAULT platform.gen_uuid_v7(),
    user_id     uuid         NOT NULL,
    code_hash   bytea        NOT NULL,
    used_at     timestamptz,
    created_at  timestamptz  NOT NULL DEFAULT now(),
    CONSTRAINT pk_mfa_recovery_code PRIMARY KEY (id),
    CONSTRAINT fk_mfa_recovery_code_user_account FOREIGN KEY (user_id) REFERENCES identity.user_account (id) ON DELETE RESTRICT
);
CREATE INDEX ix_mfa_recovery_code_user_id_unused ON identity.mfa_recovery_code (user_id) WHERE used_at IS NULL;
COMMENT ON TABLE identity.mfa_recovery_code IS 'Mã khôi phục MFA dùng một lần, chỉ lưu bản băm.';

CREATE TABLE identity.user_device (
    id            uuid         NOT NULL DEFAULT platform.gen_uuid_v7(),
    tenant_id     int          NOT NULL,
    user_id       uuid         NOT NULL,
    platform_code varchar(16)  NOT NULL,
    device_hash   bytea        NOT NULL,          -- băm định danh thiết bị do app gửi lên
    device_name   varchar(100),
    status        varchar(16)  NOT NULL DEFAULT 'ACTIVE',
    trusted_until timestamptz,                    -- thiết bị tin cậy: bỏ qua MFA tới mốc này
    first_seen_at timestamptz  NOT NULL DEFAULT now(),
    last_seen_at  timestamptz  NOT NULL DEFAULT now(),
    CONSTRAINT pk_user_device PRIMARY KEY (id),
    CONSTRAINT fk_user_device_tenant FOREIGN KEY (tenant_id) REFERENCES identity.tenant (id) ON DELETE RESTRICT,
    CONSTRAINT fk_user_device_user_account FOREIGN KEY (user_id) REFERENCES identity.user_account (id) ON DELETE RESTRICT,
    CONSTRAINT uq_user_device_user_id_device_hash UNIQUE (user_id, device_hash),
    CONSTRAINT ck_user_device_platform CHECK (platform_code IN ('IOS','ANDROID','WEB')),
    CONSTRAINT ck_user_device_status CHECK (status IN ('ACTIVE','REVOKED'))
);
COMMENT ON TABLE identity.user_device IS 'Thiết bị đã dùng để đăng nhập. Là nguồn cho màn hình "Thiết bị của tôi" và quyết định MFA theo rủi ro.';

CREATE TABLE identity.credential_key (
    id               uuid         NOT NULL DEFAULT platform.gen_uuid_v7(),
    tenant_id        int          NOT NULL,
    user_id          uuid         NOT NULL,
    user_device_id   uuid,
    key_kind         varchar(16)  NOT NULL,
    credential_id    bytea        NOT NULL,
    public_key       bytea        NOT NULL,
    cose_alg         int          NOT NULL,       -- vd -7 là ES256
    sign_count       bigint       NOT NULL DEFAULT 0,
    aaguid           uuid,
    transports       text[],
    is_backup_eligible boolean,
    status           varchar(16)  NOT NULL DEFAULT 'ACTIVE',
    created_at       timestamptz  NOT NULL DEFAULT now(),
    last_used_at     timestamptz,
    CONSTRAINT pk_credential_key PRIMARY KEY (id),
    CONSTRAINT fk_credential_key_tenant FOREIGN KEY (tenant_id) REFERENCES identity.tenant (id) ON DELETE RESTRICT,
    CONSTRAINT fk_credential_key_user_account FOREIGN KEY (user_id) REFERENCES identity.user_account (id) ON DELETE RESTRICT,
    CONSTRAINT fk_credential_key_user_device FOREIGN KEY (user_device_id) REFERENCES identity.user_device (id) ON DELETE RESTRICT,
    CONSTRAINT uq_credential_key_credential_id UNIQUE (credential_id),
    CONSTRAINT ck_credential_key_kind CHECK (key_kind IN ('WEBAUTHN','DEVICE_KEY')),
    CONSTRAINT ck_credential_key_status CHECK (status IN ('ACTIVE','REVOKED'))
);
CREATE INDEX ix_credential_key_user_id_active ON identity.credential_key (user_id) WHERE status = 'ACTIVE';
COMMENT ON TABLE identity.credential_key IS 'Passkey WebAuthn (web) và khóa gắn thiết bị (mobile, mở khóa bằng FaceID hoặc vân tay). Server chỉ giữ public key, không nhận dữ liệu sinh trắc.';

-- ---------------------------------------------------------------------
-- 4. PHIÊN (metadata bền vững, không chứa secret). Trạng thái nóng nằm ở Redis.
--    Ước lượng 20-30 triệu dòng khi giữ 90 ngày sau hết hạn, dưới ngưỡng 50 triệu của P-05.
--    Nếu vượt: partition theo tháng. Job purge và ẩn danh IP/user_agent sau 12 tháng.
-- ---------------------------------------------------------------------
CREATE TABLE identity.auth_session (
    id              uuid          NOT NULL,       -- chính là sid trong JWT (ULID do app sinh)
    tenant_id       int           NOT NULL,
    user_id         uuid          NOT NULL,
    user_device_id  uuid,
    channel_code    varchar(16)   NOT NULL,       -- WEB, APP, POS, BO, MOMO, VTM, GPBANK, TCB, BOT
    auth_methods    text[]        NOT NULL,       -- amr: pwd, otp, passkey, devkey, fed, mfa
    auth_level      smallint      NOT NULL DEFAULT 1,       -- acr: 1 một yếu tố, 2 hai yếu tố hoặc passkey, 3 khoá gắn thiết bị có xác minh sinh trắc (xem design §5.1)
    ip_address      inet,
    user_agent      varchar(512),
    created_at      timestamptz   NOT NULL DEFAULT now(),
    last_active_at  timestamptz,                  -- cập nhật bất đồng bộ theo lô
    expires_at      timestamptz   NOT NULL,
    revoked_at      timestamptz,
    revoke_reason   varchar(32),
    CONSTRAINT pk_auth_session PRIMARY KEY (id),
    CONSTRAINT fk_auth_session_tenant FOREIGN KEY (tenant_id) REFERENCES identity.tenant (id) ON DELETE RESTRICT,
    CONSTRAINT fk_auth_session_user_account FOREIGN KEY (user_id) REFERENCES identity.user_account (id) ON DELETE RESTRICT,
    CONSTRAINT fk_auth_session_user_device FOREIGN KEY (user_device_id) REFERENCES identity.user_device (id) ON DELETE RESTRICT,
    CONSTRAINT ck_auth_session_revoke_reason CHECK (revoke_reason IS NULL OR revoke_reason IN
        ('LOGOUT','LOGOUT_ALL','REUSE_DETECTED','ADMIN','PASSWORD_CHANGED','ACCOUNT_DISABLED','SESSION_LIMIT','EXPIRED'))
) WITH (fillfactor = 80);
CREATE INDEX ix_auth_session_user_id_active ON identity.auth_session (user_id) WHERE revoked_at IS NULL;
CREATE INDEX ix_auth_session_expires_at ON identity.auth_session (expires_at);
COMMENT ON TABLE identity.auth_session IS 'Metadata phiên đăng nhập (thiết bị, IP, kênh) cho "Thiết bị của tôi" và điều tra. Refresh token và trạng thái nóng ở Redis.';

-- ---------------------------------------------------------------------
-- 5. RBAC + ABAC
--    Admin chỉ gán vai trò, không gán permission trực tiếp cho người dùng.
--    Phạm vi ABAC (branchId, counterId, channelCode, routeId[]) nằm ở user_role.scope.
-- ---------------------------------------------------------------------
CREATE TABLE identity.role (
    id                   int          GENERATED ALWAYS AS IDENTITY,
    tenant_id            int          NOT NULL,
    role_code            varchar(40)  NOT NULL,
    name_vi              varchar(100) NOT NULL,
    is_system            boolean      NOT NULL DEFAULT false,
    is_sensitive         boolean      NOT NULL DEFAULT false,   -- cần duyệt bốn mắt và bắt buộc MFA
    required_scope_keys  text[]       NOT NULL DEFAULT '{}',    -- vd {branchId}: thiếu thì trả IDN-4221 SCOPE_REQUIRED
    created_at           timestamptz  NOT NULL DEFAULT now(),
    updated_at           timestamptz  NOT NULL DEFAULT now(),
    version              bigint       NOT NULL DEFAULT 0,
    CONSTRAINT pk_role PRIMARY KEY (id),
    CONSTRAINT fk_role_tenant FOREIGN KEY (tenant_id) REFERENCES identity.tenant (id) ON DELETE RESTRICT,
    CONSTRAINT uq_role_tenant_id_role_code UNIQUE (tenant_id, role_code)
);
COMMENT ON TABLE identity.role IS 'Vai trò. Là tập hợp permission, kèm cờ nhạy cảm và danh sách thuộc tính phạm vi bắt buộc.';

CREATE TABLE identity.permission (
    id               int          GENERATED ALWAYS AS IDENTITY,
    permission_code  varchar(64)  NOT NULL,                     -- vd refund.approve, ops.run.cancel
    description_vi   varchar(255),
    CONSTRAINT pk_permission PRIMARY KEY (id),
    CONSTRAINT uq_permission_permission_code UNIQUE (permission_code)
);
COMMENT ON TABLE identity.permission IS 'Danh mục permission mịn, dạng <tài nguyên>.<hành động>.';

CREATE TABLE identity.role_permission (
    role_id        int NOT NULL,
    permission_id  int NOT NULL,
    CONSTRAINT pk_role_permission PRIMARY KEY (role_id, permission_id),
    CONSTRAINT fk_role_permission_role FOREIGN KEY (role_id) REFERENCES identity.role (id) ON DELETE RESTRICT,
    CONSTRAINT fk_role_permission_permission FOREIGN KEY (permission_id) REFERENCES identity.permission (id) ON DELETE RESTRICT
);
COMMENT ON TABLE identity.role_permission IS 'Ma trận vai trò x permission.';

CREATE TABLE identity.user_role (
    user_id             uuid         NOT NULL,
    role_id             int          NOT NULL,
    scope               jsonb,                                  -- vd {"branchIds":["HNI"],"counterIds":["HNI-Q3"]}
    status              varchar(24)  NOT NULL,
    granted_by_user_id  uuid,
    granted_at          timestamptz  NOT NULL DEFAULT now(),
    expires_at          timestamptz,
    last_recertified_at timestamptz,                            -- rà soát quyền mỗi 6 tháng (BR-242)
    CONSTRAINT pk_user_role PRIMARY KEY (user_id, role_id),
    CONSTRAINT fk_user_role_user_account FOREIGN KEY (user_id) REFERENCES identity.user_account (id) ON DELETE RESTRICT,
    CONSTRAINT fk_user_role_role FOREIGN KEY (role_id) REFERENCES identity.role (id) ON DELETE RESTRICT,
    CONSTRAINT ck_user_role_status CHECK (status IN ('PENDING_APPROVAL','PENDING_MFA','ACTIVE','LOCKED','REVOKED'))
);
CREATE INDEX ix_user_role_role_id ON identity.user_role (role_id);
COMMENT ON TABLE identity.user_role IS 'Gán vai trò cho người dùng kèm phạm vi ABAC. PENDING_MFA: đã duyệt nhưng chưa thiết lập MFA, quyền chưa có hiệu lực.';

CREATE TABLE identity.role_assignment_request (
    id                    uuid         NOT NULL DEFAULT platform.gen_uuid_v7(),
    user_id               uuid         NOT NULL,
    role_id               int          NOT NULL,
    requested_scope       jsonb,
    requested_by_user_id  uuid         NOT NULL,
    approver_user_id      uuid,
    status                varchar(16)  NOT NULL DEFAULT 'PENDING',
    reason                varchar(500),
    created_at            timestamptz  NOT NULL DEFAULT now(),
    decided_at            timestamptz,
    CONSTRAINT pk_role_assignment_request PRIMARY KEY (id),
    CONSTRAINT fk_role_assignment_request_user_account FOREIGN KEY (user_id) REFERENCES identity.user_account (id) ON DELETE RESTRICT,
    CONSTRAINT fk_role_assignment_request_role FOREIGN KEY (role_id) REFERENCES identity.role (id) ON DELETE RESTRICT,
    CONSTRAINT ck_role_assignment_request_status CHECK (status IN ('PENDING','APPROVED','REJECTED','EXPIRED')),
    -- Bốn mắt (BR-150): người duyệt khác người yêu cầu và khác chính người được gán
    CONSTRAINT ck_role_assignment_request_four_eyes CHECK (
        approver_user_id IS NULL
        OR (approver_user_id <> requested_by_user_id AND approver_user_id <> user_id))
);
CREATE INDEX ix_role_assignment_request_status_pending ON identity.role_assignment_request (created_at) WHERE status = 'PENDING';
COMMENT ON TABLE identity.role_assignment_request IS 'Yêu cầu gán vai trò nhạy cảm, cần admin thứ hai phê duyệt.';

CREATE TABLE identity.staff_group_role_mapping (
    id             int          GENERATED ALWAYS AS IDENTITY,
    tenant_id      int          NOT NULL,
    idp_group      varchar(255) NOT NULL,
    role_id        int          NOT NULL,
    is_auto_grant  boolean      NOT NULL DEFAULT false,   -- chỉ cho vai trò không nhạy cảm và không cần scope (app kiểm tra)
    CONSTRAINT pk_staff_group_role_mapping PRIMARY KEY (id),
    CONSTRAINT fk_staff_group_role_mapping_tenant FOREIGN KEY (tenant_id) REFERENCES identity.tenant (id) ON DELETE RESTRICT,
    CONSTRAINT fk_staff_group_role_mapping_role FOREIGN KEY (role_id) REFERENCES identity.role (id) ON DELETE RESTRICT,
    CONSTRAINT uq_staff_group_role_mapping UNIQUE (tenant_id, idp_group, role_id)
);
COMMENT ON TABLE identity.staff_group_role_mapping IS 'Map group của authentik/Entra sang vai trò nội bộ khi đăng nhập SSO. Vai trò nhạy cảm không bao giờ tự cấp.';

-- ---------------------------------------------------------------------
-- 6. OUTBOX: dùng platform.outbox (baseline §4.1), không định nghĩa lại ở đây.
--    Topic identity.*: identity.user.registered.v1, identity.session.revoked.v1, identity.auth.login_failed.v1, ...
-- ---------------------------------------------------------------------
