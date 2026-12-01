#!/usr/bin/env bash
# CHỈ máy dev. Bật đăng nhập mật khẩu nhân viên cho realm ticket-staff (policy password.enabled: true) bằng SQL trực
# tiếp, không qua duyệt bốn mắt (CLAUDE.md A.5 cho phép ở máy dev). Môi trường thật: đề xuất và duyệt policy qua API.
# Có [employeeCode] thì gán thêm SYSTEM_ADMIN (ACTIVE) cho nhân viên đó: người quản trị đầu tiên phải gán bằng SQL.
# Nhân viên + mật khẩu tạo bằng LocalStaffAdminSeeder (IDENTITY_SEED_STAFF_ADMIN_CODE/_NAME/_PASSWORD, profile local).
# Chạy lại an toàn.
set -euo pipefail
cd "$(dirname "$0")/../.."
code="${1:-}"
docker compose exec -T postgres psql -U identity -d identity -v ON_ERROR_STOP=1 -q -t -v code="$code" <<'SQL'
BEGIN;
DO $$
DECLARE
    v_tenant  int;
    v_version int;
    v_yaml    text;
BEGIN
    SELECT id INTO v_tenant FROM identity.tenant WHERE tenant_code = 'ticket-staff';
    SELECT version, policy_yaml INTO v_version, v_yaml FROM identity.tenant_policy
    WHERE tenant_id = v_tenant AND status = 'ACTIVE' FOR UPDATE;
    IF v_yaml IS NOT NULL AND v_yaml ~ '(^|\n)password:' THEN
        RAISE NOTICE 'Policy ticket-staff đã có khối password (đã bật), không đổi gì.';
        RETURN;
    END IF;
    UPDATE identity.tenant_policy SET status = 'ARCHIVED' WHERE tenant_id = v_tenant AND status = 'ACTIVE';
    INSERT INTO identity.tenant_policy (tenant_id, version, policy_yaml, status, effective_from, base_version)
    SELECT v_tenant, coalesce(max(version), 0) + 1,
           regexp_replace(coalesce(v_yaml, ''), '(^|\n)version: [0-9]+\n',
                          '\1version: ' || (coalesce(max(version), 0) + 1) || E'\n')
               || E'password:\n  enabled: true\n',
           'ACTIVE', now(), v_version
    FROM identity.tenant_policy WHERE tenant_id = v_tenant;
    RAISE NOTICE 'Đã bật password.enabled cho ticket-staff.';
END $$;

SELECT set_config('seed.code', upper(trim(:'code')), true);
DO $$
DECLARE
    v_code text := current_setting('seed.code');
    v_user uuid;
    v_role int;
BEGIN
    IF v_code = '' THEN
        RETURN;
    END IF;
    SELECT user_id INTO v_user FROM identity.staff_profile WHERE employee_code = v_code;
    IF v_user IS NULL THEN
        RAISE EXCEPTION 'Không có nhân viên %, hãy chạy identity với IDENTITY_SEED_STAFF_ADMIN_CODE trước', v_code;
    END IF;
    SELECT r.id INTO v_role FROM identity.role r JOIN identity.tenant t ON t.id = r.tenant_id
    WHERE t.tenant_code = 'ticket-staff' AND r.role_code = 'SYSTEM_ADMIN';
    INSERT INTO identity.user_role (user_id, role_id, status, granted_at, grant_source, grant_reason)
    VALUES (v_user, v_role, 'ACTIVE', now(), 'ADMIN', 'seed máy dev')
    ON CONFLICT (user_id, role_id) DO UPDATE SET status = 'ACTIVE';
    RAISE NOTICE 'SYSTEM_ADMIN ACTIVE cho %.', v_code;
END $$;
COMMIT;
SQL
