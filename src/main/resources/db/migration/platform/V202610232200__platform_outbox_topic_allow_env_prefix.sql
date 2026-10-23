-- Cho phép topic outbox có tiền tố môi trường: <env>.<miền>.<thực thể>.<sự kiện>.v<N> (vd dev.notification.otp.sms.v1).
-- Tiền tố là tuỳ chọn để tương thích ngược với các hàng đang lưu topic logic 4 đoạn (vd identity.user.registered.v1).
-- Pattern mới là tập cha của pattern cũ nên mọi hàng hiện có đều qua kiểm tra.
-- Trong môi trường thật, migration này thuộc đội Platform (xem V202610190001__platform_bootstrap.sql).
-- Bảng phân vùng: DROP/ADD trên bảng cha áp xuống mọi partition, giữ ACCESS EXCLUSIVE trong lúc quét lại dữ liệu.

ALTER TABLE platform.outbox DROP CONSTRAINT ck_outbox_topic;

ALTER TABLE platform.outbox ADD CONSTRAINT ck_outbox_topic
    CHECK (topic ~ '^([a-z0-9]+\.)?[a-z0-9]+\.[a-z0-9_]+\.[a-z0-9_]+\.v[0-9]+$');