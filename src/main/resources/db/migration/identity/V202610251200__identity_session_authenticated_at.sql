-- Lần xác thực mạnh gần nhất của phiên (đăng nhập hoặc step-up), nguồn của claim auth_time. NULL (phiên cũ) = created_at.
ALTER TABLE identity.auth_session ADD COLUMN authenticated_at timestamptz;
