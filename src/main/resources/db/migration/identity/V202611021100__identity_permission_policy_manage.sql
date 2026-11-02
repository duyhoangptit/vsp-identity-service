-- Quyền công bố policy theo tenant (/api/v1/admin/policies), cấp cho SYSTEM_ADMIN của realm nhân viên.
INSERT INTO identity.permission (permission_code, description_vi) VALUES
    ('identity.policy.manage', 'Xem và công bố policy xác thực theo tenant')
ON CONFLICT (permission_code) DO NOTHING;

INSERT INTO identity.role_permission (role_id, permission_id)
SELECT r.id, p.id
FROM identity.role r
JOIN identity.tenant t ON t.id = r.tenant_id AND t.tenant_code = 'ticket-staff'
JOIN identity.permission p ON p.permission_code = 'identity.policy.manage'
WHERE r.role_code = 'SYSTEM_ADMIN'
ON CONFLICT DO NOTHING;
