-- Application file (vsp-file-platform: quản trị file trên Platform Console — cấu hình virus scan,
-- danh sách/thống kê file, lịch sử upload/download). Application 'file' đã có từ V202611041000;
-- migration này chỉ thêm permission và vai trò. Quyền kiểm ở /api/admin/** của file-platform
-- theo claim perms.

INSERT INTO identity.permission (permission_code, description_vi, application_id)
SELECT v.code, v.description_vi, a.id
FROM (VALUES
    ('file.asset.view',    'Xem danh sách, chi tiết, thống kê file'),
    ('file.history.view',  'Xem lịch sử upload/download và lịch sử thay đổi cấu hình file'),
    ('file.config.view',   'Xem cấu hình loại file và virus scan'),
    ('file.config.manage', 'Sửa cấu hình loại file, bật/tắt virus scan')
) AS v(code, description_vi)
JOIN identity.application a ON a.app_code = split_part(v.code, '.', 1)
ON CONFLICT (permission_code) DO NOTHING;

INSERT INTO identity.role (tenant_id, role_code, name_vi, is_system, is_sensitive, required_scope_keys, application_id)
SELECT t.id, v.role_code, v.name_vi, false, v.is_sensitive, '{}'::text[], a.id
FROM identity.tenant t
CROSS JOIN (VALUES
    ('FILE_ADMIN',  'Quản trị file',      true),
    ('FILE_VIEWER', 'Xem thông tin file', false)
) AS v(role_code, name_vi, is_sensitive)
JOIN identity.application a ON a.app_code = 'file'
WHERE t.tenant_code = 'ticket-staff'
ON CONFLICT (tenant_id, role_code) DO NOTHING;

INSERT INTO identity.role_permission (role_id, permission_id)
SELECT r.id, p.id
FROM (VALUES
    ('FILE_ADMIN',  'file.asset.view'),
    ('FILE_ADMIN',  'file.history.view'),
    ('FILE_ADMIN',  'file.config.view'),
    ('FILE_ADMIN',  'file.config.manage'),

    ('FILE_VIEWER', 'file.asset.view'),
    ('FILE_VIEWER', 'file.history.view'),
    ('FILE_VIEWER', 'file.config.view')
) AS m(role_code, permission_code)
JOIN identity.tenant t ON t.tenant_code = 'ticket-staff'
JOIN identity.role r ON r.tenant_id = t.id AND r.role_code = m.role_code
JOIN identity.permission p ON p.permission_code = m.permission_code
ON CONFLICT DO NOTHING;
