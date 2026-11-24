-- Application job (vsp-job-quartz system-report-job: lập lịch và chạy job Quartz/Batch). Mọi API đều cần quyền.

INSERT INTO identity.application (app_code, name_vi) VALUES ('job', 'Job Scheduler')
ON CONFLICT (app_code) DO NOTHING;

INSERT INTO identity.permission (permission_code, description_vi, application_id)
SELECT v.code, v.description_vi, a.id
FROM (VALUES
    ('job.task.view',         'Xem task, lịch chạy và lịch sử chạy'),
    ('job.task.operate',      'Chạy ngay, bắt đầu, tạm dừng, tiếp tục task'),
    ('job.task.manage',       'Tạo, xoá task'),
    ('job.definition.manage', 'Tạo, sửa, xoá định nghĩa job'),
    ('job.pgp_key.view',      'Xem cấu hình khoá PGP theo công ty'),
    ('job.pgp_key.manage',    'Tạo, sửa, xoá cấu hình khoá PGP theo công ty')
) AS v(code, description_vi)
JOIN identity.application a ON a.app_code = split_part(v.code, '.', 1)
ON CONFLICT (permission_code) DO NOTHING;

INSERT INTO identity.role (tenant_id, role_code, name_vi, is_system, is_sensitive, required_scope_keys, application_id)
SELECT t.id, v.role_code, v.name_vi, false, v.is_sensitive, '{}'::text[], a.id
FROM identity.tenant t
CROSS JOIN (VALUES
    ('JOB_ADMIN',    'Quản trị Job Scheduler',   true),
    ('JOB_OPERATOR', 'Vận hành job',             false),
    ('JOB_VIEWER',   'Xem job (chỉ đọc)',        false)
) AS v(role_code, name_vi, is_sensitive)
JOIN identity.application a ON a.app_code = 'job'
WHERE t.tenant_code = 'ticket-staff'
ON CONFLICT (tenant_id, role_code) DO NOTHING;

INSERT INTO identity.role_permission (role_id, permission_id)
SELECT r.id, p.id
FROM (VALUES
    ('JOB_ADMIN',    'job.task.view'),
    ('JOB_ADMIN',    'job.task.operate'),
    ('JOB_ADMIN',    'job.task.manage'),
    ('JOB_ADMIN',    'job.definition.manage'),
    ('JOB_ADMIN',    'job.pgp_key.view'),
    ('JOB_ADMIN',    'job.pgp_key.manage'),

    ('JOB_OPERATOR', 'job.task.view'),
    ('JOB_OPERATOR', 'job.task.operate'),

    ('JOB_VIEWER',   'job.task.view')
) AS m(role_code, permission_code)
JOIN identity.tenant t ON t.tenant_code = 'ticket-staff'
JOIN identity.role r ON r.tenant_id = t.id AND r.role_code = m.role_code
JOIN identity.permission p ON p.permission_code = m.permission_code
ON CONFLICT DO NOTHING;
