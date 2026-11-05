-- Thêm chiều "application" cho RBAC: mỗi permission và role thuộc đúng một application,
-- mã permission đổi sang <app>.<resource>.<action>. Đổi mã tại chỗ nên role_permission giữ nguyên.
-- Chạy được trên DB sạch lẫn DB đã có seed cũ.

CREATE TABLE identity.application (
    id          int          GENERATED ALWAYS AS IDENTITY,
    app_code    varchar(32)  NOT NULL,
    name_vi     varchar(100) NOT NULL,
    status      varchar(16)  NOT NULL DEFAULT 'ACTIVE',
    created_at  timestamptz  NOT NULL DEFAULT now(),
    updated_at  timestamptz  NOT NULL DEFAULT now(),
    version     bigint       NOT NULL DEFAULT 0,
    CONSTRAINT pk_application PRIMARY KEY (id),
    CONSTRAINT uq_application_app_code UNIQUE (app_code),
    CONSTRAINT ck_application_app_code CHECK (app_code ~ '^[a-z][a-z0-9-]*$'),
    CONSTRAINT ck_application_status CHECK (status IN ('ACTIVE','DISABLED'))
);
COMMENT ON TABLE identity.application IS 'Ứng dụng (hệ thống con) mà vai trò và permission thuộc về. app_code là đoạn đầu của mã permission.';

INSERT INTO identity.application (app_code, name_vi) VALUES
    ('identity',     'Identity Service'),
    ('ticket',       'Ticket Platform'),
    ('notification', 'Notification Hub'),
    ('file',         'File Storage');

ALTER TABLE identity.permission ADD COLUMN application_id int;
ALTER TABLE identity.role ADD COLUMN application_id int;

-- Đổi mã permission cũ (mã identity.* giữ nguyên). Mã đã đúng dạng mới thì không đụng tới (chạy lại an toàn).
UPDATE identity.permission p
SET permission_code = m.new_code
FROM (VALUES
    ('booking.view',           'ticket.booking.view'),
    ('booking.sell.counter',   'ticket.booking.sell_counter'),
    ('booking.change',         'ticket.booking.change'),
    ('booking.cancel',         'ticket.booking.cancel'),
    ('ticket.reissue',         'ticket.ticket.reissue'),
    ('refund.request',         'ticket.refund.request'),
    ('refund.approve',         'ticket.refund.approve'),
    ('trip.view',              'ticket.trip.view'),
    ('trip.manage',            'ticket.trip.manage'),
    ('ops.run.manage',         'ticket.ops_run.manage'),
    ('ops.run.cancel',         'ticket.ops_run.cancel'),
    ('pos.shift.manage',       'ticket.pos_shift.manage'),
    ('pricing.view',           'ticket.pricing.view'),
    ('pricing.manage',         'ticket.pricing.manage'),
    ('promotion.view',         'ticket.promotion.view'),
    ('promotion.manage',       'ticket.promotion.manage'),
    ('promotion.approve',      'ticket.promotion.approve'),
    ('campaign.view',          'ticket.campaign.view'),
    ('campaign.manage',        'ticket.campaign.manage'),
    ('content.manage',         'ticket.content.manage'),
    ('customer.view',          'ticket.customer.view'),
    ('support.case.handle',    'ticket.support_case.handle'),
    ('support.case.escalate',  'ticket.support_case.escalate'),
    ('report.sales.view',      'ticket.sales_report.view'),
    ('report.marketing.view',  'ticket.marketing_report.view'),
    ('report.finance.view',    'ticket.finance_report.view'),
    ('reconciliation.manage',  'ticket.reconciliation.manage'),
    ('audit.log.view',         'ticket.audit_log.view')
) AS m(old_code, new_code)
WHERE p.permission_code = m.old_code;

UPDATE identity.permission p
SET application_id = a.id
FROM identity.application a
WHERE a.app_code = split_part(p.permission_code, '.', 1);

UPDATE identity.role r
SET application_id = a.id
FROM identity.application a
WHERE a.app_code = CASE WHEN r.role_code IN ('SYSTEM_ADMIN', 'USER_ADMIN') THEN 'identity' ELSE 'ticket' END;

ALTER TABLE identity.permission ALTER COLUMN application_id SET NOT NULL;
ALTER TABLE identity.role ALTER COLUMN application_id SET NOT NULL;
ALTER TABLE identity.permission ADD CONSTRAINT fk_permission_application
    FOREIGN KEY (application_id) REFERENCES identity.application (id) ON DELETE RESTRICT;
ALTER TABLE identity.role ADD CONSTRAINT fk_role_application
    FOREIGN KEY (application_id) REFERENCES identity.application (id) ON DELETE RESTRICT;
ALTER TABLE identity.permission ADD CONSTRAINT ck_permission_permission_code
    CHECK (permission_code ~ '^[a-z][a-z0-9-]*\.[a-z][a-z0-9_]*\.[a-z][a-z0-9_]*$');

CREATE INDEX ix_permission_application_id ON identity.permission (application_id);
CREATE INDEX ix_role_application_id ON identity.role (application_id);

UPDATE identity.permission
SET description_vi = 'Tạo, sửa, chạy chiến dịch marketing của Ticket'
WHERE permission_code = 'ticket.campaign.manage';

COMMENT ON COLUMN identity.permission.permission_code IS 'Dạng <app_code>.<resource>.<action>; đoạn đầu phải bằng app_code của application_id.';

-- Đoạn đầu mã permission phải bằng app_code. Mã sai định dạng để ck_permission_permission_code từ chối.
CREATE FUNCTION identity.check_permission_application() RETURNS trigger LANGUAGE plpgsql AS $$
DECLARE
    v_app_code varchar(32);
BEGIN
    IF NEW.permission_code !~ '^[a-z][a-z0-9-]*\.[a-z][a-z0-9_]*\.[a-z][a-z0-9_]*$' THEN
        RETURN NEW;
    END IF;
    SELECT app_code INTO v_app_code FROM identity.application WHERE id = NEW.application_id;
    IF v_app_code IS DISTINCT FROM split_part(NEW.permission_code, '.', 1) THEN
        RAISE EXCEPTION 'Mã permission % không thuộc application %', NEW.permission_code, v_app_code
            USING ERRCODE = 'check_violation', CONSTRAINT = 'ck_permission_application_prefix';
    END IF;
    RETURN NEW;
END $$;

CREATE TRIGGER tg_permission_application
    BEFORE INSERT OR UPDATE ON identity.permission
    FOR EACH ROW EXECUTE FUNCTION identity.check_permission_application();

-- Role chỉ chứa permission cùng application.
CREATE FUNCTION identity.check_role_permission_application() RETURNS trigger LANGUAGE plpgsql AS $$
DECLARE
    v_role_app int;
    v_perm_app int;
BEGIN
    SELECT application_id INTO v_role_app FROM identity.role WHERE id = NEW.role_id;
    SELECT application_id INTO v_perm_app FROM identity.permission WHERE id = NEW.permission_id;
    IF v_role_app IS DISTINCT FROM v_perm_app THEN
        RAISE EXCEPTION 'Role % và permission % thuộc application khác nhau', NEW.role_id, NEW.permission_id
            USING ERRCODE = 'check_violation', CONSTRAINT = 'ck_role_permission_same_application';
    END IF;
    RETURN NEW;
END $$;

CREATE TRIGGER tg_role_permission_application
    BEFORE INSERT OR UPDATE ON identity.role_permission
    FOR EACH ROW EXECUTE FUNCTION identity.check_role_permission_application();
