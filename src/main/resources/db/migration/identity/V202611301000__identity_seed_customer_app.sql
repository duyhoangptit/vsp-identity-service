-- Application customer (vsp-customer-service: CSKH tra cứu/khoá khách, thống kê, xuất dữ liệu có duyệt bốn mắt).
-- Quyền kiểm ở /api/v1/admin/** của customer-service theo claim perms (spec customer-service mục 9).
-- Application không tạo được qua API nên seed ở đây; permission và vai trò seed cùng để môi trường mới dùng được ngay.

INSERT INTO identity.application (app_code, name_vi) VALUES ('customer', 'Customer Service')
ON CONFLICT (app_code) DO NOTHING;

INSERT INTO identity.permission (permission_code, description_vi, application_id)
SELECT v.code, v.description_vi, a.id
FROM (VALUES
    ('customer.account.view',   'Tìm và xem hồ sơ khách hàng, trạng thái tài khoản, nhật ký thao tác CSKH'),
    ('customer.account.manage', 'Vô hiệu hoá, kích hoạt lại tài khoản khách hàng'),
    ('customer.stats.view',     'Xem thống kê khách hàng'),
    ('customer.export.request', 'Tạo, huỷ yêu cầu xuất dữ liệu khách hàng'),
    ('customer.export.approve', 'Duyệt, từ chối yêu cầu xuất dữ liệu khách hàng')
) AS v(code, description_vi)
JOIN identity.application a ON a.app_code = split_part(v.code, '.', 1)
ON CONFLICT (permission_code) DO NOTHING;

INSERT INTO identity.role (tenant_id, role_code, name_vi, is_system, is_sensitive, required_scope_keys, application_id)
SELECT t.id, v.role_code, v.name_vi, false, v.is_sensitive, '{}'::text[], a.id
FROM identity.tenant t
CROSS JOIN (VALUES
    ('CUSTOMER_CARE_AGENT',     'Nhân viên CSKH',                       false),
    ('CUSTOMER_STATS_ANALYST',  'Phân tích thống kê khách hàng (lập)',  false),
    ('CUSTOMER_STATS_APPROVER', 'Duyệt xuất dữ liệu khách hàng',        false),
    ('CUSTOMER_ADMIN',          'Quản trị Customer Service',            true)
) AS v(role_code, name_vi, is_sensitive)
JOIN identity.application a ON a.app_code = 'customer'
WHERE t.tenant_code = 'ticket-staff'
ON CONFLICT (tenant_id, role_code) DO NOTHING;

INSERT INTO identity.role_permission (role_id, permission_id)
SELECT r.id, p.id
FROM (VALUES
    ('CUSTOMER_CARE_AGENT',     'customer.account.view'),
    ('CUSTOMER_CARE_AGENT',     'customer.account.manage'),

    ('CUSTOMER_STATS_ANALYST',  'customer.stats.view'),
    ('CUSTOMER_STATS_ANALYST',  'customer.export.request'),

    ('CUSTOMER_STATS_APPROVER', 'customer.stats.view'),
    ('CUSTOMER_STATS_APPROVER', 'customer.export.approve'),

    ('CUSTOMER_ADMIN',          'customer.account.view'),
    ('CUSTOMER_ADMIN',          'customer.account.manage'),
    ('CUSTOMER_ADMIN',          'customer.stats.view'),
    ('CUSTOMER_ADMIN',          'customer.export.request'),
    ('CUSTOMER_ADMIN',          'customer.export.approve')
) AS m(role_code, permission_code)
JOIN identity.tenant t ON t.tenant_code = 'ticket-staff'
JOIN identity.role r ON r.tenant_id = t.id AND r.role_code = m.role_code
JOIN identity.permission p ON p.permission_code = m.permission_code
ON CONFLICT DO NOTHING;
