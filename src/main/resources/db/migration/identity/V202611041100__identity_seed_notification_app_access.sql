-- Permission và role của application notification (Notification Hub) và vai trò APP_ACCESS_MANAGER (app identity).
-- Mỗi dòng gắn application_id theo app_code; trigger bảo đảm mã permission đúng tiền tố và role chỉ chứa permission cùng app.

INSERT INTO identity.permission (permission_code, description_vi, application_id)
SELECT v.code, v.description_vi, a.id
FROM (VALUES
    ('notification.dashboard.view',   'Dashboard sản lượng, tỉ lệ theo kênh'),
    ('notification.message.view',     'Tra cứu notification, timeline (nội dung đã che PII/OTP)'),
    ('notification.message.resend',   'Gửi lại notification lỗi'),
    ('notification.template.view',    'Xem template'),
    ('notification.template.manage',  'Tạo, sửa, xem trước, tắt template'),
    ('notification.channel.view',     'Xem cấu hình kênh/provider (secret luôn che)'),
    ('notification.channel.manage',   'Sửa cấu hình provider, thay secret, test kết nối, bật/tắt'),
    ('notification.client.manage',    'Quản lý client gửi (secret, rate limit, scope)'),
    ('notification.alert.manage',     'Rule cảnh báo, người nhận cảnh báo'),
    ('notification.audit.view',       'Nhật ký thay đổi cấu hình'),
    ('identity.app_access.grant',     'Gán/thu hồi role thuộc các application trong phạm vi; xem ma trận role của các application đó'),
    ('identity.app_access.approve',   'Duyệt/từ chối yêu cầu gán role nhạy cảm và rà soát định kỳ cho các application trong phạm vi'),
    ('identity.staff.view',           'Tìm nhân viên trong danh bạ để chọn người cấp quyền (không gồm tạo, sửa, vô hiệu tài khoản)')
) AS v(code, description_vi)
JOIN identity.application a ON a.app_code = split_part(v.code, '.', 1)
ON CONFLICT (permission_code) DO NOTHING;

INSERT INTO identity.role (tenant_id, role_code, name_vi, is_system, is_sensitive, required_scope_keys, application_id)
SELECT t.id, v.role_code, v.name_vi, false, v.is_sensitive, v.scope_keys::text[], a.id
FROM identity.tenant t
CROSS JOIN (VALUES
    ('NOTIFICATION_ADMIN',           'Quản trị Notification Hub',            true,  '{}',             'notification'),
    ('NOTIFICATION_TEMPLATE_EDITOR', 'Biên tập template Notification Hub',   false, '{}',             'notification'),
    ('NOTIFICATION_SUPPORT',         'Hỗ trợ Notification Hub',              false, '{}',             'notification'),
    ('NOTIFICATION_AUDITOR',         'Kiểm toán Notification Hub (chỉ xem)', false, '{}',             'notification'),
    ('APP_ACCESS_MANAGER',           'Quản lý cấp quyền application',        true,  '{applications}', 'identity')
) AS v(role_code, name_vi, is_sensitive, scope_keys, app_code)
JOIN identity.application a ON a.app_code = v.app_code
WHERE t.tenant_code = 'ticket-staff'
ON CONFLICT (tenant_id, role_code) DO NOTHING;

INSERT INTO identity.role_permission (role_id, permission_id)
SELECT r.id, p.id
FROM (VALUES
    ('NOTIFICATION_ADMIN',           'notification.dashboard.view'),
    ('NOTIFICATION_ADMIN',           'notification.message.view'),
    ('NOTIFICATION_ADMIN',           'notification.message.resend'),
    ('NOTIFICATION_ADMIN',           'notification.template.view'),
    ('NOTIFICATION_ADMIN',           'notification.template.manage'),
    ('NOTIFICATION_ADMIN',           'notification.channel.view'),
    ('NOTIFICATION_ADMIN',           'notification.channel.manage'),
    ('NOTIFICATION_ADMIN',           'notification.client.manage'),
    ('NOTIFICATION_ADMIN',           'notification.alert.manage'),
    ('NOTIFICATION_ADMIN',           'notification.audit.view'),

    ('NOTIFICATION_TEMPLATE_EDITOR', 'notification.dashboard.view'),
    ('NOTIFICATION_TEMPLATE_EDITOR', 'notification.template.view'),
    ('NOTIFICATION_TEMPLATE_EDITOR', 'notification.template.manage'),

    ('NOTIFICATION_SUPPORT',         'notification.dashboard.view'),
    ('NOTIFICATION_SUPPORT',         'notification.message.view'),
    ('NOTIFICATION_SUPPORT',         'notification.message.resend'),
    ('NOTIFICATION_SUPPORT',         'notification.template.view'),

    ('NOTIFICATION_AUDITOR',         'notification.dashboard.view'),
    ('NOTIFICATION_AUDITOR',         'notification.message.view'),
    ('NOTIFICATION_AUDITOR',         'notification.template.view'),
    ('NOTIFICATION_AUDITOR',         'notification.channel.view'),
    ('NOTIFICATION_AUDITOR',         'notification.audit.view'),

    ('APP_ACCESS_MANAGER',           'identity.app_access.grant'),
    ('APP_ACCESS_MANAGER',           'identity.app_access.approve'),
    ('APP_ACCESS_MANAGER',           'identity.staff.view')
) AS m(role_code, permission_code)
JOIN identity.tenant t ON t.tenant_code = 'ticket-staff'
JOIN identity.role r ON r.tenant_id = t.id AND r.role_code = m.role_code
JOIN identity.permission p ON p.permission_code = m.permission_code
ON CONFLICT DO NOTHING;
