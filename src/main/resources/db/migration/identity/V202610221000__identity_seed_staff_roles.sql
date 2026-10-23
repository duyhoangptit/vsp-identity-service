-- Master data vai trò và permission cho realm nhân viên (ticket-staff).
-- Permission dạng <tài nguyên>.<hành động>. Các BC khác tự kiểm tra permission này, Identity chỉ cấp.
-- Vai trò có required_scope_keys = {branchIds} phải gán kèm phạm vi chi nhánh (thiếu thì IDN-4221).
-- Vai trò nhạy cảm (is_sensitive) đi qua duyệt bốn mắt, không tự cấp qua group SSO.
-- Chưa seed staff_group_role_mapping vì tên group authentik/Entra chưa chốt.

INSERT INTO identity.permission (permission_code, description_vi) VALUES
    ('booking.view',            'Xem đơn đặt vé'),
    ('booking.sell.counter',    'Bán vé tại quầy/POS'),
    ('booking.change',          'Đổi chuyến, đổi thông tin hành khách trên đơn'),
    ('booking.cancel',          'Huỷ đơn đặt vé'),
    ('ticket.reissue',          'Cấp lại, in lại vé'),
    ('refund.request',          'Tạo yêu cầu hoàn tiền'),
    ('refund.approve',          'Duyệt hoặc từ chối hoàn tiền'),
    ('trip.view',               'Xem tuyến, chuyến, sơ đồ ghế'),
    ('trip.manage',             'Tạo, sửa lịch chạy, mở/đóng bán chuyến'),
    ('ops.run.manage',          'Điều hành chuyến: gán xe, tài xế, đổi giờ'),
    ('ops.run.cancel',          'Huỷ chuyến đang vận hành'),
    ('pos.shift.manage',        'Mở ca, chốt ca, đối chiếu tiền quầy'),
    ('pricing.view',            'Xem bảng giá'),
    ('pricing.manage',          'Tạo, sửa bảng giá và quy tắc giá'),
    ('promotion.view',          'Xem chương trình khuyến mãi, mã giảm giá'),
    ('promotion.manage',        'Tạo, sửa chương trình khuyến mãi, mã giảm giá'),
    ('promotion.approve',       'Duyệt chương trình khuyến mãi trước khi chạy'),
    ('campaign.view',           'Xem chiến dịch marketing'),
    ('campaign.manage',         'Tạo, sửa, chạy chiến dịch marketing và gửi thông báo hàng loạt'),
    ('content.manage',          'Quản lý banner, bài viết, nội dung hiển thị'),
    ('customer.view',           'Tra cứu hồ sơ và lịch sử giao dịch của khách'),
    ('support.case.handle',     'Tiếp nhận và xử lý yêu cầu hỗ trợ khách'),
    ('support.case.escalate',   'Phân công, xử lý ca hỗ trợ leo thang'),
    ('report.sales.view',       'Xem báo cáo doanh thu, bán vé'),
    ('report.marketing.view',   'Xem báo cáo hiệu quả marketing'),
    ('report.finance.view',     'Xem báo cáo tài chính'),
    ('reconciliation.manage',   'Đối soát thanh toán, đối tác'),
    ('audit.log.view',          'Xem nhật ký kiểm toán')
ON CONFLICT (permission_code) DO NOTHING;

INSERT INTO identity.role (tenant_id, role_code, name_vi, is_system, is_sensitive, required_scope_keys)
SELECT t.id, v.role_code, v.name_vi, false, v.is_sensitive, v.scope_keys::text[]
FROM identity.tenant t
CROSS JOIN (VALUES
    ('USER_ADMIN',               'Quản trị người dùng',            false, '{}'),
    ('MARKETING_MANAGER',        'Quản lý marketing',              false, '{}'),
    ('MARKETING_DEPUTY_MANAGER', 'Phó quản lý marketing',          false, '{}'),
    ('MARKETING_STAFF',          'Nhân viên marketing',            false, '{}'),
    ('TICKET_OFFICE_MANAGER',    'Quản lý phòng vé',               true,  '{}'),
    ('TICKET_OFFICE_DEPUTY',     'Phó quản lý phòng vé',           false, '{}'),
    ('COUNTER_AGENT',            'Nhân viên quầy vé',              false, '{branchIds}'),
    ('COUNTER_SUPERVISOR',       'Trưởng quầy',                    false, '{branchIds}'),
    ('REFUND_APPROVER',          'Người duyệt hoàn tiền',          true,  '{}'),
    ('OPS_MANAGER',              'Quản lý điều hành vận hành',     true,  '{}'),
    ('OPS_STAFF',                'Nhân viên điều hành',            false, '{}'),
    ('PRICING_MANAGER',          'Quản lý giá vé',                 true,  '{}'),
    ('CUSTOMER_SUPPORT_LEAD',    'Trưởng nhóm chăm sóc khách hàng', false, '{}'),
    ('CUSTOMER_SUPPORT_AGENT',   'Nhân viên chăm sóc khách hàng',  false, '{}'),
    ('FINANCE_ACCOUNTANT',       'Kế toán đối soát',               false, '{}'),
    ('AUDITOR',                  'Kiểm toán nội bộ (chỉ xem)',     false, '{}')
) AS v(role_code, name_vi, is_sensitive, scope_keys)
WHERE t.tenant_code = 'ticket-staff'
ON CONFLICT (tenant_id, role_code) DO NOTHING;

INSERT INTO identity.role_permission (role_id, permission_id)
SELECT r.id, p.id
FROM (VALUES
    ('USER_ADMIN',               'identity.user.manage'),

    ('MARKETING_MANAGER',        'promotion.view'),
    ('MARKETING_MANAGER',        'promotion.manage'),
    ('MARKETING_MANAGER',        'promotion.approve'),
    ('MARKETING_MANAGER',        'campaign.view'),
    ('MARKETING_MANAGER',        'campaign.manage'),
    ('MARKETING_MANAGER',        'content.manage'),
    ('MARKETING_MANAGER',        'pricing.view'),
    ('MARKETING_MANAGER',        'report.marketing.view'),
    ('MARKETING_MANAGER',        'report.sales.view'),

    ('MARKETING_DEPUTY_MANAGER', 'promotion.view'),
    ('MARKETING_DEPUTY_MANAGER', 'promotion.manage'),
    ('MARKETING_DEPUTY_MANAGER', 'campaign.view'),
    ('MARKETING_DEPUTY_MANAGER', 'campaign.manage'),
    ('MARKETING_DEPUTY_MANAGER', 'content.manage'),
    ('MARKETING_DEPUTY_MANAGER', 'pricing.view'),
    ('MARKETING_DEPUTY_MANAGER', 'report.marketing.view'),

    ('MARKETING_STAFF',          'promotion.view'),
    ('MARKETING_STAFF',          'campaign.view'),
    ('MARKETING_STAFF',          'content.manage'),
    ('MARKETING_STAFF',          'report.marketing.view'),

    ('TICKET_OFFICE_MANAGER',    'booking.view'),
    ('TICKET_OFFICE_MANAGER',    'booking.sell.counter'),
    ('TICKET_OFFICE_MANAGER',    'booking.change'),
    ('TICKET_OFFICE_MANAGER',    'booking.cancel'),
    ('TICKET_OFFICE_MANAGER',    'ticket.reissue'),
    ('TICKET_OFFICE_MANAGER',    'refund.request'),
    ('TICKET_OFFICE_MANAGER',    'trip.view'),
    ('TICKET_OFFICE_MANAGER',    'trip.manage'),
    ('TICKET_OFFICE_MANAGER',    'pos.shift.manage'),
    ('TICKET_OFFICE_MANAGER',    'pricing.view'),
    ('TICKET_OFFICE_MANAGER',    'customer.view'),
    ('TICKET_OFFICE_MANAGER',    'report.sales.view'),

    ('TICKET_OFFICE_DEPUTY',     'booking.view'),
    ('TICKET_OFFICE_DEPUTY',     'booking.sell.counter'),
    ('TICKET_OFFICE_DEPUTY',     'booking.change'),
    ('TICKET_OFFICE_DEPUTY',     'ticket.reissue'),
    ('TICKET_OFFICE_DEPUTY',     'refund.request'),
    ('TICKET_OFFICE_DEPUTY',     'trip.view'),
    ('TICKET_OFFICE_DEPUTY',     'pos.shift.manage'),
    ('TICKET_OFFICE_DEPUTY',     'pricing.view'),
    ('TICKET_OFFICE_DEPUTY',     'customer.view'),
    ('TICKET_OFFICE_DEPUTY',     'report.sales.view'),

    ('COUNTER_AGENT',            'booking.view'),
    ('COUNTER_AGENT',            'booking.sell.counter'),
    ('COUNTER_AGENT',            'booking.change'),
    ('COUNTER_AGENT',            'ticket.reissue'),
    ('COUNTER_AGENT',            'refund.request'),
    ('COUNTER_AGENT',            'trip.view'),
    ('COUNTER_AGENT',            'pricing.view'),

    ('COUNTER_SUPERVISOR',       'booking.view'),
    ('COUNTER_SUPERVISOR',       'booking.sell.counter'),
    ('COUNTER_SUPERVISOR',       'booking.change'),
    ('COUNTER_SUPERVISOR',       'booking.cancel'),
    ('COUNTER_SUPERVISOR',       'ticket.reissue'),
    ('COUNTER_SUPERVISOR',       'refund.request'),
    ('COUNTER_SUPERVISOR',       'trip.view'),
    ('COUNTER_SUPERVISOR',       'pricing.view'),
    ('COUNTER_SUPERVISOR',       'pos.shift.manage'),
    ('COUNTER_SUPERVISOR',       'report.sales.view'),

    ('REFUND_APPROVER',          'booking.view'),
    ('REFUND_APPROVER',          'refund.request'),
    ('REFUND_APPROVER',          'refund.approve'),
    ('REFUND_APPROVER',          'customer.view'),

    ('OPS_MANAGER',              'trip.view'),
    ('OPS_MANAGER',              'trip.manage'),
    ('OPS_MANAGER',              'ops.run.manage'),
    ('OPS_MANAGER',              'ops.run.cancel'),
    ('OPS_MANAGER',              'booking.view'),
    ('OPS_MANAGER',              'report.sales.view'),

    ('OPS_STAFF',                'trip.view'),
    ('OPS_STAFF',                'ops.run.manage'),
    ('OPS_STAFF',                'booking.view'),

    ('PRICING_MANAGER',          'pricing.view'),
    ('PRICING_MANAGER',          'pricing.manage'),
    ('PRICING_MANAGER',          'promotion.view'),
    ('PRICING_MANAGER',          'promotion.approve'),
    ('PRICING_MANAGER',          'report.sales.view'),

    ('CUSTOMER_SUPPORT_LEAD',    'booking.view'),
    ('CUSTOMER_SUPPORT_LEAD',    'booking.change'),
    ('CUSTOMER_SUPPORT_LEAD',    'booking.cancel'),
    ('CUSTOMER_SUPPORT_LEAD',    'ticket.reissue'),
    ('CUSTOMER_SUPPORT_LEAD',    'refund.request'),
    ('CUSTOMER_SUPPORT_LEAD',    'customer.view'),
    ('CUSTOMER_SUPPORT_LEAD',    'support.case.handle'),
    ('CUSTOMER_SUPPORT_LEAD',    'support.case.escalate'),

    ('CUSTOMER_SUPPORT_AGENT',   'booking.view'),
    ('CUSTOMER_SUPPORT_AGENT',   'booking.change'),
    ('CUSTOMER_SUPPORT_AGENT',   'ticket.reissue'),
    ('CUSTOMER_SUPPORT_AGENT',   'refund.request'),
    ('CUSTOMER_SUPPORT_AGENT',   'customer.view'),
    ('CUSTOMER_SUPPORT_AGENT',   'support.case.handle'),

    ('FINANCE_ACCOUNTANT',       'booking.view'),
    ('FINANCE_ACCOUNTANT',       'reconciliation.manage'),
    ('FINANCE_ACCOUNTANT',       'report.finance.view'),
    ('FINANCE_ACCOUNTANT',       'report.sales.view'),

    ('AUDITOR',                  'audit.log.view'),
    ('AUDITOR',                  'report.sales.view'),
    ('AUDITOR',                  'report.finance.view'),
    ('AUDITOR',                  'report.marketing.view')
) AS m(role_code, permission_code)
JOIN identity.tenant t ON t.tenant_code = 'ticket-staff'
JOIN identity.role r ON r.tenant_id = t.id AND r.role_code = m.role_code
JOIN identity.permission p ON p.permission_code = m.permission_code
ON CONFLICT DO NOTHING;
