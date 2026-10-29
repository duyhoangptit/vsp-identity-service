-- Mỗi thiết bị tối đa một khoá DEVICE_KEY ACTIVE, kể cả khi hai yêu cầu gắn khoá chạy song song.
-- Gắn lại khoá phải ghi REVOKED cho khoá cũ trước khi thêm khoá mới.
CREATE UNIQUE INDEX uq_credential_key_user_device_id_active
    ON identity.credential_key (user_device_id)
    WHERE status = 'ACTIVE' AND key_kind = 'DEVICE_KEY';
