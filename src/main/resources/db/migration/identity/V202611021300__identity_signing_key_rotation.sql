-- Xoay khoá ký (CLAUDE.md mục 5.4): mỗi realm tối đa một khoá PENDING, để hai pod chạy job cùng lúc không tạo hai khoá.
CREATE UNIQUE INDEX uq_signing_key_tenant_id_pending ON identity.signing_key (tenant_id) WHERE status = 'PENDING';

-- Quyền xem và xoay khoá ký (/api/v1/admin/signing-keys), cấp cho SYSTEM_ADMIN của realm nhân viên.
INSERT INTO identity.permission (permission_code, description_vi) VALUES
    ('identity.key.rotate', 'Xem và xoay khoá ký JWT theo realm')
ON CONFLICT (permission_code) DO NOTHING;

INSERT INTO identity.role_permission (role_id, permission_id)
SELECT r.id, p.id
FROM identity.role r
JOIN identity.tenant t ON t.id = r.tenant_id AND t.tenant_code = 'ticket-staff'
JOIN identity.permission p ON p.permission_code = 'identity.key.rotate'
WHERE r.role_code = 'SYSTEM_ADMIN'
ON CONFLICT DO NOTHING;
