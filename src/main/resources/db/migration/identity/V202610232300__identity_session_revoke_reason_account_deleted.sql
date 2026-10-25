-- Lý do thu hồi phiên khi tài khoản bị ẩn danh hoá theo yêu cầu xoá dữ liệu (passenger.pii.erased.v1, NĐ13).
ALTER TABLE identity.auth_session DROP CONSTRAINT ck_auth_session_revoke_reason;

ALTER TABLE identity.auth_session ADD CONSTRAINT ck_auth_session_revoke_reason CHECK (revoke_reason IS NULL OR revoke_reason IN
    ('LOGOUT','LOGOUT_ALL','REUSE_DETECTED','ADMIN','PASSWORD_CHANGED','ACCOUNT_DISABLED','ACCOUNT_DELETED',
     'SESSION_LIMIT','EXPIRED'));
