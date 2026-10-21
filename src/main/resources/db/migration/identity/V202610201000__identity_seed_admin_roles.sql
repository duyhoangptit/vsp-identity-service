-- Quyền quản trị Identity và vai trò SYSTEM_ADMIN (nhạy cảm, cần duyệt bốn mắt) cho realm nhân viên.
-- Người quản trị đầu tiên không tự gán được (bốn mắt cần ít nhất hai người): xem CLAUDE.md mục A.5.
INSERT INTO identity.permission (permission_code, description_vi) VALUES
    ('identity.user.manage',  'Gán/thu hồi vai trò, vô hiệu hoá/kích hoạt tài khoản, xem ma trận vai trò'),
    ('identity.role.approve', 'Duyệt hoặc từ chối yêu cầu gán vai trò nhạy cảm')
ON CONFLICT (permission_code) DO NOTHING;

INSERT INTO identity.role (tenant_id, role_code, name_vi, is_system, is_sensitive, required_scope_keys)
SELECT t.id, 'SYSTEM_ADMIN', 'Quản trị hệ thống', true, true, '{}'
FROM identity.tenant t WHERE t.tenant_code = 'ticket-staff'
ON CONFLICT (tenant_id, role_code) DO NOTHING;

INSERT INTO identity.role_permission (role_id, permission_id)
SELECT r.id, p.id
FROM identity.role r
JOIN identity.tenant t ON t.id = r.tenant_id AND t.tenant_code = 'ticket-staff'
JOIN identity.permission p ON p.permission_code IN ('identity.user.manage', 'identity.role.approve')
WHERE r.role_code = 'SYSTEM_ADMIN'
ON CONFLICT DO NOTHING;
