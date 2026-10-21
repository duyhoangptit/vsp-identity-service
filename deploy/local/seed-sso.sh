#!/usr/bin/env bash
# Ghi cấu hình authentik cho realm nhân viên vào idp_config (máy dev). Đọc AUTHENTIK_CLIENT_ID và
# AUTHENTIK_ISSUER_URI từ môi trường (nạp .env trước). Secret KHÔNG nằm trong DB: dùng IDENTITY_SSO_CLIENT_SECRET.
set -euo pipefail
: "${AUTHENTIK_CLIENT_ID:?thiếu AUTHENTIK_CLIENT_ID}" "${AUTHENTIK_ISSUER_URI:?thiếu AUTHENTIK_ISSUER_URI}"
cd "$(dirname "$0")/../.."
docker compose exec -T postgres psql -U identity -d identity -v ON_ERROR_STOP=1 \
  -v client_id="$AUTHENTIK_CLIENT_ID" -v issuer="$AUTHENTIK_ISSUER_URI" <<'SQL'
INSERT INTO identity.idp_config (tenant_id, provider_code, client_id, client_secret_ref, issuer_url, scopes, attribute_mapping)
SELECT t.id, 'AUTHENTIK', :'client_id', 'env:IDENTITY_SSO_CLIENT_SECRET', :'issuer',
       ARRAY['openid','profile','email'],
       '{"displayName":"name","groups":"groups"}'::jsonb
FROM identity.tenant t WHERE t.tenant_code = 'ticket-staff'
ON CONFLICT (tenant_id, provider_code, COALESCE(channel_code, '')) DO UPDATE
   SET client_id = EXCLUDED.client_id, issuer_url = EXCLUDED.issuer_url, scopes = EXCLUDED.scopes,
       attribute_mapping = EXCLUDED.attribute_mapping, is_enabled = true, updated_at = now();
SQL
echo "Đã ghi idp_config cho ticket-staff (AUTHENTIK)."
