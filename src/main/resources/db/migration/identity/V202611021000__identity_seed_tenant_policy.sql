-- Policy v1 của hai realm, đúng YAML đã chốt ở CLAUDE.md mục 6. Policy engine nạp bản ACTIVE (cache 60 giây).
-- Đổi policy: thêm dòng version mới, chuyển bản cũ sang ARCHIVED rồi bản mới sang ACTIVE trong cùng transaction
-- (chỉ mục duy nhất uq_tenant_policy_tenant_id_active cho phép một bản ACTIVE mỗi tenant).
INSERT INTO identity.tenant_policy (tenant_id, version, policy_yaml, status, effective_from)
SELECT t.id, 1, $policy$# tenant: ticket-customer
version: 1
password:
  minLength: 10
  algorithm: ARGON2ID
  paramsVersion: 1          # tăng khi nâng tham số. Login sẽ rehash nếu thấp hơn
  checkBreached: true
lockout:
  maxFailures: 5            # sai 5 lần
  lockDuration: 15m         # khoá 15 phút, gửi cảnh báo cho chủ tài khoản
  notifyOwner: true
token:
  accessTtl: 15m
  refreshTtl: 30d
  reuseGrace: 10s
session:
  maxActivePerUser: 5
mfa:
  mode: RISK_BASED
  triggers: [NEW_DEVICE, GEO_VELOCITY, SENSITIVE_ACTION]
  sensitiveActions: [CHANGE_PHONE, CHANGE_EMAIL, REFUND_HIGH_VALUE]   # ngưỡng lấy từ tham số hệ thống
  factors: [SMS, EMAIL, TOTP, PASSKEY, DEVICE_KEY]
registration:
  requiredIdentifier: PHONE # BR-099: SĐT VN đã xác thực OTP là định danh chính, email tuỳ chọn
  verifyBeforeFirstHold: true   # tài khoản tạo từ social phải xác thực SĐT trước khi giữ chỗ
  guestCheckout: true       # khách vãng lai vẫn mua được, không cần tài khoản
otp:
  length: 6
  ttl: 5m
  maxAttempts: 3            # BR-100: sai 3 lần thì khoá
  lockDuration: 30m         # khoá xác thực 30 phút cho định danh đó
  resendCooldown: 60s
  maxPerIdentifierPerHour: 5
  maxPerIpPerHour: 20
federation:
  providers: [GOOGLE, APPLE, FACEBOOK, VNEID]
  linkOnlyIfEmailVerifiedBothSides: true
partnerChannels:            # đăng nhập từ webview đối tác (EP-08-F-002, 2b)
  MOMO:   { scopes: [booking:self] }
  GPBANK: { scopes: [booking:self] }
# --- Khối dưới đây chỉ bật ở giai đoạn ví (feature flag). Ngưỡng số tiền KHÔNG đặt ở đây. ---
pin:
  enabled: false
  length: 6
  maxFailures: 5
  lockDuration: 30m
  forbidSimplePatterns: true     # 123456, 000000, ngày sinh...
stepUp:
  enabled: false
  assertionTtl: 120s
  tiers:                         # payment/ví chọn tier theo số tiền, KYC, rủi ro. Identity chỉ thực thi
    T1: { accept: [PIN, DEVICE_KEY, PASSKEY] }
    T2: { accept: [DEVICE_KEY, PASSKEY], requireUserVerification: true, requireBoundDevice: true }
  sensitiveActions: [LINK_PAYMENT_SOURCE, UNLINK_PAYMENT_SOURCE, CHANGE_PIN, CHANGE_PHONE, WITHDRAW_TO_BANK]
deviceBinding:
  enabled: false
  maxBoundDevicesPerUser: 3
  newDeviceCooldown: 24h         # phát sự kiện để ví hạ hạn mức, Identity không tự quyết hạn mức
$policy$, 'ACTIVE', now()
FROM identity.tenant t
WHERE t.tenant_code = 'ticket-customer';

INSERT INTO identity.tenant_policy (tenant_id, version, policy_yaml, status, effective_from)
SELECT t.id, 1, $policy$# tenant: ticket-staff
version: 1
token:
  accessTtl: 15m
session:
  idleTtl: 30m
  absoluteTtl: 8h           # BR-101: phiên backoffice và POS hết hạn sau 8 giờ hoặc khi chốt ca
  closeOnShiftClose: [POS]  # nhận pos.shift.closed.v1 thì thu hồi phiên POS của ca đó
  maxActivePerUser: 3
sso:
  provider: AUTHENTIK
  requireAmr: [mfa]         # authentik phải xác nhận đã MFA
  jitProvision: true
  groupClaim: groups
roles:
  sensitive: [REFUND_APPROVER, OPS_MANAGER, SYSTEM_ADMIN]   # cần duyệt bốn mắt, không tự cấp qua group
  fourEyesApproval: true
  mfaSetupDeadline: 7d
lifecycle:
  disableAfterInactive: 90d
  recertifyEvery: 6m
  revokeSessionsOnDisableWithin: 60s
stepUp:
  actions: [REFUND_APPROVE, OPS_RUN_CANCEL, USER_ADMIN]
  maxAge: 10m               # phải xác thực lại trong 10 phút gần nhất
$policy$, 'ACTIVE', now()
FROM identity.tenant t
WHERE t.tenant_code = 'ticket-staff';
