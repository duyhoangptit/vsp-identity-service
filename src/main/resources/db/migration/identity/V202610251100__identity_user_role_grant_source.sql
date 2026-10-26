-- Nguồn cấp vai trò: ADMIN (gán tay, kể cả qua duyệt bốn mắt) hay SSO_GROUP (tự cấp theo group authentik/Entra).
-- Chỉ vai trò SSO_GROUP bị thu hồi tự động khi nhân viên rời group; vai trò admin gán không bị đụng tới.
-- Dòng cũ nhận ADMIN: không bị thu hồi tự động (an toàn về phía giữ nguyên quyền admin đã thấy).
ALTER TABLE identity.user_role ADD COLUMN grant_source varchar(16) NOT NULL DEFAULT 'ADMIN';

ALTER TABLE identity.user_role ADD CONSTRAINT ck_user_role_grant_source CHECK (grant_source IN ('ADMIN','SSO_GROUP'));
