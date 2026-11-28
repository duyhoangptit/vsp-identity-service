-- Quản trị nhân viên, vai trò, mã quyền qua API (spec 2026-11-28-staff-admin-api-design).

-- Lý do của lần cấp hiện hành (gán lại ghi đè, kể cả thành NULL; đồng bộ group SSO ghi NULL).
ALTER TABLE identity.user_role ADD COLUMN grant_reason varchar(500);

-- Vai trò tạo, sửa qua API; lưu trữ thay vì xoá vì user_role/role_assignment_request cũ còn trỏ tới.
ALTER TABLE identity.role
    ADD COLUMN status             varchar(16) NOT NULL DEFAULT 'ACTIVE',
    ADD COLUMN updated_by_user_id uuid;
ALTER TABLE identity.role ADD CONSTRAINT ck_role_status CHECK (status IN ('ACTIVE','ARCHIVED'));

ALTER TABLE identity.permission
    ADD COLUMN created_at timestamptz NOT NULL DEFAULT now(),
    ADD COLUMN updated_at timestamptz NOT NULL DEFAULT now();

-- Quyền định nghĩa vai trò và danh mục mã quyền, chỉ cho SYSTEM_ADMIN.
INSERT INTO identity.permission (permission_code, description_vi, application_id)
SELECT 'identity.role.manage', 'Tạo, sửa vai trò và danh mục mã quyền', a.id
FROM identity.application a WHERE a.app_code = 'identity'
ON CONFLICT (permission_code) DO NOTHING;

INSERT INTO identity.role_permission (role_id, permission_id)
SELECT r.id, p.id
FROM identity.role r
JOIN identity.tenant t ON t.id = r.tenant_id AND t.tenant_code = 'ticket-staff'
JOIN identity.permission p ON p.permission_code = 'identity.role.manage'
WHERE r.role_code = 'SYSTEM_ADMIN'
ON CONFLICT DO NOTHING;

-- Giai đoạn này tắt duyệt chéo khi gán vai trò (roles.fourEyesApproval: false), chỉ khi policy realm nhân viên vẫn là
-- bản seed duy nhất (version 1, ACTIVE). Môi trường đã đổi policy thì giữ nguyên: đề xuất policy mới qua API.
DO $$
DECLARE
    v_tenant int;
    v_yaml   text;
BEGIN
    SELECT id INTO v_tenant FROM identity.tenant WHERE tenant_code = 'ticket-staff';
    IF v_tenant IS NULL THEN
        RETURN;
    END IF;
    IF (SELECT count(*) FROM identity.tenant_policy WHERE tenant_id = v_tenant) <> 1 THEN
        RETURN;
    END IF;
    SELECT policy_yaml INTO v_yaml FROM identity.tenant_policy
    WHERE tenant_id = v_tenant AND version = 1 AND status = 'ACTIVE';
    IF v_yaml IS NULL OR position('fourEyesApproval: true' IN v_yaml) = 0 THEN
        RETURN;
    END IF;
    UPDATE identity.tenant_policy SET status = 'ARCHIVED' WHERE tenant_id = v_tenant AND version = 1;
    INSERT INTO identity.tenant_policy (tenant_id, version, policy_yaml, status, effective_from, base_version)
    VALUES (v_tenant, 2,
            replace(replace(v_yaml, 'fourEyesApproval: true', 'fourEyesApproval: false'),
                    E'\nversion: 1\n', E'\nversion: 2\n'),
            'ACTIVE', now(), 1);
END $$;
