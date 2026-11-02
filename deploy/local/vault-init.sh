#!/usr/bin/env bash
# Bật Vault Transit cho khoá ký JWT trên máy dev (container vault ở dev mode, token dev-root). Chạy lại an toàn.
# Sau đó chạy service với IDENTITY_SIGNING_PROVIDER=vault IDENTITY_VAULT_TOKEN=dev-root; job tự tạo khoá cho từng realm.
# Vault dev mode giữ dữ liệu trong bộ nhớ: khởi động lại container thì mất khoá, cần xoá dòng identity.signing_key
# (TRUNCATE identity.signing_key) để job tạo lại.
#
# Identity có mount Transit riêng (identity-transit/) để policy chỉ cấp đúng đường dẫn một đoạn bằng "+":
#   keys/<tên> (tạo, đọc khoá công khai), keys/<tên>/rotate, sign/<tên>.
# Mọi đường dẫn khác bị từ chối mặc định: keys/<tên>/config (bật exportable là không tắt lại được, deletion_allowed,
# min_*_version), trim, export, backup, xoá khoá. Không dùng glob "identity-jwt-*": "*" khớp cả đường dẫn con nên
# cấp "update" trên keys/<tên>/config, và Vault chọn luật có wildcard muộn hơn nên "deny" thêm vào bị bỏ qua.
set -euo pipefail
cd "$(dirname "$0")/../.."
docker compose exec -T -e VAULT_ADDR=http://127.0.0.1:8200 -e VAULT_TOKEN=dev-root vault sh -c '
  vault secrets list -format=json | grep -q "\"identity-transit/\"" || vault secrets enable -path=identity-transit transit
  # Transit đòi "update" khi ghi keys/<tên> kể cả lần tạo đầu; ghi lại lên khoá đã có không đổi được cấu hình của nó.
  vault policy write identity-signing - <<POLICY
path "identity-transit/keys/+"        { capabilities = ["create", "read", "update"] }
path "identity-transit/keys/+/rotate" { capabilities = ["update"] }
path "identity-transit/sign/+"        { capabilities = ["update"] }
POLICY
'
echo "Đã bật identity-transit và policy identity-signing."
