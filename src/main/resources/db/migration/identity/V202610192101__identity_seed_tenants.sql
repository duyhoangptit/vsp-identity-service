-- Hai realm bắt buộc. Issuer là giá trị mặc định cho local, môi trường thật đổi bằng migration riêng
-- hoặc cập nhật theo host công khai của gateway.
INSERT INTO identity.tenant (tenant_code, realm_type, issuer) VALUES
    ('ticket-customer',   'CUSTOMER',   'http://localhost:8080/t/ticket-customer'),
    ('ticket-staff',      'STAFF',      'http://localhost:8080/t/ticket-staff'),
    ('ticket-advertiser', 'ADVERTISER', 'http://localhost:8080/t/ticket-advertiser');
