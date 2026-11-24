-- Application catalog (vsp-catalog-service: danh mục dùng chung, lịch & ngày nghỉ, dữ liệu tham chiếu, setting,
-- giờ hệ thống). Quyền đọc catalog chỉ cần token hợp lệ; các quyền dưới đây là quyền ghi/xem dữ liệu nhạy cảm.

INSERT INTO identity.application (app_code, name_vi) VALUES ('catalog', 'Catalog Service')
ON CONFLICT (app_code) DO NOTHING;

INSERT INTO identity.permission (permission_code, description_vi, application_id)
SELECT v.code, v.description_vi, a.id
FROM (VALUES
    ('catalog.lookup.manage',    'Tạo, sửa, xoá loại danh mục (dropdown) và giá trị'),
    ('catalog.calendar.manage',  'Quản lý lịch làm việc, ngày nghỉ lễ, ngày làm bù/nghỉ thêm'),
    ('catalog.reference.manage', 'Quản lý quốc gia, tiền tệ, ngân hàng (kể cả logo), đơn vị hành chính'),
    ('catalog.setting.view',     'Xem cấu hình hệ thống không công khai'),
    ('catalog.setting.manage',   'Tạo, sửa, xoá cấu hình hệ thống'),
    ('catalog.import.execute',   'Import CSV (cần thêm quyền manage của loại dữ liệu), xem lịch sử import'),
    ('catalog.clock.manage',     'Đổi giờ hệ thống dùng chung (chỉ môi trường không phải production)')
) AS v(code, description_vi)
JOIN identity.application a ON a.app_code = split_part(v.code, '.', 1)
ON CONFLICT (permission_code) DO NOTHING;

INSERT INTO identity.role (tenant_id, role_code, name_vi, is_system, is_sensitive, required_scope_keys, application_id)
SELECT t.id, v.role_code, v.name_vi, false, v.is_sensitive, '{}'::text[], a.id
FROM identity.tenant t
CROSS JOIN (VALUES
    ('CATALOG_ADMIN',          'Quản trị danh mục dùng chung',          true),
    ('CATALOG_EDITOR',         'Biên tập danh mục dùng chung',          false),
    ('CATALOG_CLOCK_OPERATOR', 'Vận hành giờ hệ thống (môi trường test)', false)
) AS v(role_code, name_vi, is_sensitive)
JOIN identity.application a ON a.app_code = 'catalog'
WHERE t.tenant_code = 'ticket-staff'
ON CONFLICT (tenant_id, role_code) DO NOTHING;

INSERT INTO identity.role_permission (role_id, permission_id)
SELECT r.id, p.id
FROM (VALUES
    ('CATALOG_ADMIN',          'catalog.lookup.manage'),
    ('CATALOG_ADMIN',          'catalog.calendar.manage'),
    ('CATALOG_ADMIN',          'catalog.reference.manage'),
    ('CATALOG_ADMIN',          'catalog.setting.view'),
    ('CATALOG_ADMIN',          'catalog.setting.manage'),
    ('CATALOG_ADMIN',          'catalog.import.execute'),
    ('CATALOG_ADMIN',          'catalog.clock.manage'),

    ('CATALOG_EDITOR',         'catalog.lookup.manage'),
    ('CATALOG_EDITOR',         'catalog.calendar.manage'),
    ('CATALOG_EDITOR',         'catalog.reference.manage'),
    ('CATALOG_EDITOR',         'catalog.setting.view'),
    ('CATALOG_EDITOR',         'catalog.import.execute'),

    ('CATALOG_CLOCK_OPERATOR', 'catalog.clock.manage')
) AS m(role_code, permission_code)
JOIN identity.tenant t ON t.tenant_code = 'ticket-staff'
JOIN identity.role r ON r.tenant_id = t.id AND r.role_code = m.role_code
JOIN identity.permission p ON p.permission_code = m.permission_code
ON CONFLICT DO NOTHING;
