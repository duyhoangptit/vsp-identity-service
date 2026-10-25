-- Lý do thu hồi phiên POS khi ca bị chốt (pos.shift.closed.v1, BR-101).
ALTER TABLE identity.auth_session DROP CONSTRAINT ck_auth_session_revoke_reason;

ALTER TABLE identity.auth_session ADD CONSTRAINT ck_auth_session_revoke_reason CHECK (revoke_reason IS NULL OR revoke_reason IN
    ('LOGOUT','LOGOUT_ALL','REUSE_DETECTED','ADMIN','PASSWORD_CHANGED','ACCOUNT_DISABLED','ACCOUNT_DELETED',
     'SHIFT_CLOSED','SESSION_LIMIT','EXPIRED'));
