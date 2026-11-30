-- Ghi chú khi admin khoá nhân viên (lý do OTHER hoặc bổ sung). disabled_reason giữ mã (StaffDisableReason hoặc mã hệ
-- thống INACTIVE, IDP_DEACTIVATED). Có thể chứa PII nên không đưa vào sự kiện user.disabled.
ALTER TABLE identity.user_account ADD COLUMN disabled_note varchar(500);
