# Deploy identity-service (VPS + Docker Compose + GitHub Actions)

Theo chuẩn `devops/standards/README.md`.

## Luồng CI/CD

```
push / merge PR vào sit ──► ci (mvn verify: unit + ArchUnit/Modulith + *IntegrationTest)
                   │ success
                   ▼
               deploy: build image ──► push GHCR ──► SSH vào VPS ──► deploy.sh <git-sha>
                                                         pull → up --wait → không healthy thì rollback tag cũ
```

- Image: `ghcr.io/duyhoangptit/vsp-identity-service/backend:<sha>` (kèm `latest`).
- Chỉ chạy app, dùng hạ tầng chung trên network `vinspeed-network`: `vinspeed-postgres` (DB `identity`, Flyway
  tự migrate schema `platform` + `identity`), `vinspeed-redis`, `vinspeed-kafka` (outbox relay, consumer).
- App khác gọi qua `identity-backend:8080` (JWKS: `http://identity-backend:8080/t/ticket-staff/.well-known/jwks.json`).
- Log: JSON ra stdout (profile `container` bật sẵn trong image) → Alloy → Loki, label `service="backend"`,
  `project="identity"`.
- Rollback thủ công: Actions → **deploy** → *Run workflow* → `tag` = SHA cũ (không build lại).

- **Nhánh `sit`:** chỉ push / merge vào `sit` mới deploy. `deploy.yml` chạy lại `ci.yml` (workflow_call) làm gate rồi mới build + deploy; `ci.yml` vẫn chạy cho nhánh mặc định và mọi PR (không deploy).

## 1. Chuẩn bị VPS (một lần)

```bash
mkdir -p <vinspeed>/identity     # đặt đường dẫn tuyệt đối này vào GitHub variable DEPLOY_DIR
docker exec -it vinspeed-postgres psql -U "$POSTGRES_USER" -d "$POSTGRES_DB" \
  -c "CREATE USER identity WITH PASSWORD '<mật-khẩu>';" \
  -c "CREATE DATABASE identity OWNER identity;"
cd <vinspeed>/identity
cp env.example .env
cp app.env.example app.env && chmod 600 app.env
openssl rand -base64 32   # chạy 2 lần: IDENTITY_PII_ENC_KEY, IDENTITY_PII_INDEX_KEY
```

Điền `app.env`: mật khẩu DB, `SPRING_DATA_REDIS_PASSWORD` (= `REDIS_PASSWORD` của hạ tầng), hai khoá PII
(thiếu thì service không khởi động; **mất khoá là mất toàn bộ SĐT/email**, phải sao lưu), secret SSO authentik,
`IDENTITY_SSO_REDIRECT_URI` (phải khai trong provider authentik), `IDENTITY_SSO_POST_LOGIN_REDIRECT`.
Sau lần chạy đầu, ghi dòng `idp_config` cho realm `ticket-staff` như `deploy/local/seed-sso.sh`
(`docker exec -i vinspeed-postgres psql -U identity -d identity ...`).

Khoá ký JWT: VPS chưa có Vault nên `IDENTITY_SIGNING_PROVIDER=local` — khoá sinh lúc khởi động, mỗi lần
redeploy/restart đổi khoá và token đã cấp mất hiệu lực (người dùng đăng nhập lại). Môi trường thật phải dùng
`vault` (CLAUDE.md mục A.5).

`env.example` / `app.env.example` chỉ là mẫu trong repo: copy lên VPS một lần (workflow chỉ copy
`compose.yaml` và `deploy.sh`, không bao giờ đụng `.env` / `app.env`).

## 2. GitHub (Settings → Secrets and variables → Actions)

| Loại | Tên | Giá trị |
|---|---|---|
| Secret | `VPS_HOST`, `VPS_USER` | host + user deploy (thuộc group docker) |
| Secret | `VPS_SSH_KEY` | private key không passphrase (`ssh-keygen -t ed25519 -N ''`), public key trong `authorized_keys` |
| Secret | `VPS_KNOWN_HOSTS` | output `ssh-keyscan <vps>` |
| Secret | `VPS_PORT` | (tuỳ chọn) mặc định 22 |
| Variable | `DEPLOY_DIR` | ví dụ `/home/deploy/vinspeed/identity` (mặc định `/opt/identity`) |
| Variable | `APP_URL` | (tuỳ chọn) URL public, hiện trên environment |
| Environment | `vinspeed-uat` | tạo environment này (có thể bật required reviewers) |

## 3. Nginx trên host (TLS)

```nginx
location / { proxy_pass http://127.0.0.1:8181; proxy_set_header Host $host;
             proxy_set_header X-Forwarded-For $proxy_add_x_forwarded_for; proxy_set_header X-Forwarded-Proto $scheme; }
location /actuator { return 404; }
location /internal { return 404; }
```

`/actuator` và `/internal` không public; Prometheus scrape `identity-backend:8080/actuator/prometheus` qua
`vinspeed-network`.

## Deploy local (chỉ service này)

```bash
./deploy/local/redeploy.sh   # build jar + build lại image + restart service "identity" trong devops/compose.local.yaml
```
