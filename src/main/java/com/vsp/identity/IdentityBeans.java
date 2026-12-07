package com.vsp.identity;

import com.vsp.identity.shared.infrastructure.config.IdentityProperties;

import io.micrometer.core.instrument.MeterRegistry;
import java.time.Clock;
import java.time.Duration;
import java.util.List;
import com.vsp.identity.auth.infrastructure.redis.RedisPartnerFlowStore;
import com.vsp.identity.auth.domain.PartnerFlowStorePort;
import com.vsp.identity.auth.application.PartnerLoginService;
import com.vsp.identity.auth.api.PartnerLoginApi;
import java.util.Set;
import java.util.Map;
import com.vsp.identity.auth.infrastructure.social.NimbusSocialTokenVerifier;
import com.vsp.identity.auth.infrastructure.redis.RedisSocialFlowStore;
import com.vsp.identity.auth.domain.SocialTokenVerifierPort;
import com.vsp.identity.auth.domain.SocialFlowStorePort;
import com.vsp.identity.auth.application.SocialLoginService;
import com.vsp.identity.auth.api.SocialLoginApi;
import org.springframework.http.client.SimpleClientHttpRequestFactory;
import org.springframework.web.client.RestClient;
import org.springframework.beans.factory.ObjectProvider;
import org.springframework.beans.factory.annotation.Value;
import org.springframework.boot.autoconfigure.condition.ConditionalOnProperty;
import org.springframework.beans.factory.annotation.Qualifier;
import org.springframework.context.annotation.Bean;
import org.springframework.context.annotation.Primary;
import org.springframework.context.annotation.Configuration;
import org.springframework.data.redis.core.StringRedisTemplate;
import org.springframework.jdbc.core.simple.JdbcClient;
import org.apache.kafka.common.TopicPartition;
import org.springframework.kafka.core.KafkaTemplate;
import org.springframework.kafka.listener.CommonErrorHandler;
import org.springframework.kafka.listener.DeadLetterPublishingRecoverer;
import org.springframework.kafka.listener.DefaultErrorHandler;
import org.springframework.util.backoff.ExponentialBackOff;
import org.springframework.transaction.support.TransactionTemplate;
import tools.jackson.databind.json.JsonMapper;
import com.vsp.identity.account.api.AccountErasureApi;
import com.vsp.identity.account.application.AccountErasureService;
import com.vsp.identity.account.application.AccountService;
import com.vsp.identity.account.infrastructure.messaging.PiiErasedListener;
import com.vsp.identity.session.infrastructure.messaging.PosShiftClosedListener;
import com.vsp.identity.account.domain.ConsentCatalogPort;
import com.vsp.identity.account.domain.ConsentPurpose;
import com.vsp.identity.account.infrastructure.client.CachingConsentCatalog;
import com.vsp.identity.account.infrastructure.client.HttpConsentCatalog;
import com.vsp.identity.account.infrastructure.client.StaticConsentCatalog;
import com.vsp.identity.auth.domain.RegistrationTicketPort;
import com.vsp.identity.auth.infrastructure.redis.RedisRegistrationTicketStore;
import com.vsp.identity.account.domain.UserAccountRepository;
import com.vsp.identity.account.infrastructure.persistence.JdbcUserAccountRepository;
import com.vsp.identity.auth.api.AuthApi;
import com.vsp.identity.auth.api.IdentifierChangeApi;
import com.vsp.identity.auth.application.AuthService;
import com.vsp.identity.auth.application.IdentifierChangeService;
import com.vsp.identity.mfa.api.MfaApi;
import com.vsp.identity.mfa.application.OtpService;
import com.vsp.identity.mfa.domain.OtpChannels;
import com.vsp.identity.mfa.domain.OtpPolicy;
import com.vsp.identity.mfa.domain.OtpSenderPort;
import com.vsp.identity.mfa.domain.OtpStorePort;
import com.vsp.identity.mfa.infrastructure.client.LoggingOtpSender;
import com.vsp.identity.mfa.infrastructure.client.NotificationOtpSender;
import com.vsp.identity.mfa.infrastructure.redis.RedisOtpStore;
import com.vsp.identity.policy.api.PolicyAdminApi;
import com.vsp.identity.policy.api.PolicyApi;
import com.vsp.identity.policy.api.TenantApi;
import com.vsp.identity.policy.application.PolicyAdminService;
import com.vsp.identity.policy.application.PolicyQueryService;
import com.vsp.identity.policy.application.TenantQueryService;
import com.vsp.identity.policy.domain.PolicyParserPort;
import com.vsp.identity.policy.domain.TenantPolicyRepository;
import com.vsp.identity.policy.domain.TenantRepository;
import com.vsp.identity.policy.infrastructure.persistence.JdbcTenantPolicyRepository;
import com.vsp.identity.policy.infrastructure.persistence.JdbcTenantRepository;
import com.vsp.identity.policy.infrastructure.yaml.YamlPolicyParser;
import com.vsp.identity.rbac.api.AppAccessApi;
import com.vsp.identity.rbac.api.RbacApi;
import com.vsp.identity.rbac.infrastructure.scheduling.PendingMfaLockJob;
import com.vsp.identity.rbac.infrastructure.scheduling.RecertificationReminderJob;
import com.vsp.identity.rbac.infrastructure.scheduling.RoleRequestExpiryJob;
import com.vsp.identity.account.infrastructure.scheduling.InactiveAccountDisableJob;
import com.vsp.identity.session.infrastructure.scheduling.SessionPurgeJob;
import com.vsp.identity.staffbroker.api.StaffReconcileApi;
import com.vsp.identity.staffbroker.application.StaffReconcileService;
import com.vsp.identity.staffbroker.infrastructure.client.AuthentikUserDirectory;
import com.vsp.identity.staffbroker.infrastructure.scheduling.StaffReconcileJob;
import com.vsp.identity.rbac.application.AppAccessService;
import com.vsp.identity.rbac.application.RbacService;
import com.vsp.identity.rbac.domain.RbacRepository;
import com.vsp.identity.rbac.domain.ApplicationRepository;
import com.vsp.identity.rbac.domain.RoleRepository;
import com.vsp.identity.rbac.infrastructure.persistence.JdbcApplicationRepository;
import com.vsp.identity.rbac.infrastructure.persistence.JdbcRbacRepository;
import com.vsp.identity.rbac.infrastructure.persistence.JdbcRoleRepository;
import com.vsp.identity.account.api.AccountApi;
import com.vsp.identity.auth.api.DeviceKeyAuthApi;
import com.vsp.identity.auth.application.DeviceKeyAuthService;
import com.vsp.identity.device.api.DeviceApi;
import com.vsp.identity.device.application.DeviceService;
import com.vsp.identity.device.domain.DeviceChallengeStorePort;
import com.vsp.identity.device.domain.DeviceKeyVerifierPort;
import com.vsp.identity.device.domain.DeviceRepository;
import com.vsp.identity.device.infrastructure.crypto.JcaDeviceKeyVerifier;
import com.vsp.identity.device.infrastructure.persistence.JdbcDeviceRepository;
import com.vsp.identity.device.infrastructure.redis.RedisDeviceChallengeStore;
import com.vsp.identity.federation.api.FederationApi;
import com.vsp.identity.federation.application.FederationService;
import com.vsp.identity.federation.domain.FederationRepository;
import com.vsp.identity.federation.infrastructure.persistence.JdbcFederationRepository;
import com.vsp.identity.staffbroker.api.StaffBrokerApi;
import com.vsp.identity.staffbroker.application.StaffBrokerService;
import com.vsp.identity.staffbroker.domain.GroupRoleMappingRepository;
import com.vsp.identity.staffbroker.domain.OidcClientPort;
import com.vsp.identity.staffbroker.domain.SsoStorePort;
import com.vsp.identity.staffbroker.api.StaffDirectoryApi;
import com.vsp.identity.staffbroker.application.StaffDirectoryService;
import com.vsp.identity.staffbroker.domain.StaffProfileRepository;
import com.vsp.identity.staffbroker.infrastructure.oidc.FederatedOidcClient;
import com.vsp.identity.federation.api.OidcClientApi;
import com.vsp.identity.federation.infrastructure.oidc.NimbusOidcClient;
import com.vsp.identity.staffbroker.infrastructure.persistence.JdbcGroupRoleMappingRepository;
import com.vsp.identity.staffbroker.infrastructure.persistence.JdbcStaffProfileRepository;
import com.vsp.identity.staffbroker.infrastructure.redis.RedisSsoStore;
import com.vsp.identity.auth.domain.DeviceTrustPort;
import com.vsp.identity.auth.domain.MfaChallengeStorePort;
import com.vsp.identity.auth.infrastructure.redis.RedisDeviceTrustStore;
import com.vsp.identity.auth.infrastructure.redis.RedisMfaChallengeStore;
import com.vsp.identity.credential.api.CredentialApi;
import com.vsp.identity.credential.application.CredentialService;
import com.vsp.identity.credential.domain.CredentialRepository;
import com.vsp.identity.credential.domain.LoginThrottlePort;
import com.vsp.identity.credential.domain.PasswordHasherPort;
import com.vsp.identity.credential.infrastructure.persistence.JdbcCredentialRepository;
import com.vsp.identity.credential.infrastructure.redis.RedisLoginThrottle;
import com.vsp.identity.credential.infrastructure.security.Argon2PasswordHasher;
import com.vsp.identity.session.api.SessionApi;
import com.vsp.identity.session.application.SessionService;
import com.vsp.identity.session.domain.SessionDenylistPort;
import com.vsp.identity.session.domain.SessionPolicyPort;
import com.vsp.identity.session.infrastructure.policy.RealmSessionPolicyAdapter;
import com.vsp.identity.session.domain.SessionRepository;
import com.vsp.identity.session.infrastructure.persistence.JdbcSessionRepository;
import com.vsp.identity.session.infrastructure.redis.RedisSessionDenylist;
import com.vsp.identity.shared.infrastructure.outbox.JdbcOutboxAdapter;
import com.vsp.identity.shared.infrastructure.outbox.OutboxRelay;
import com.vsp.identity.shared.infrastructure.security.AesGcmPiiCipher;
import com.vsp.identity.shared.infrastructure.security.RedisRateLimiter;
import com.vsp.identity.shared.infrastructure.tx.SpringUnitOfWork;
import com.vsp.identity.shared.kernel.DomainException;
import com.vsp.identity.shared.kernel.IdentityError;
import com.vsp.identity.shared.port.OutboxPort;
import com.vsp.identity.shared.port.PiiCipherPort;
import com.vsp.identity.shared.port.RateLimiterPort;
import com.vsp.identity.shared.port.UnitOfWorkPort;
import com.vsp.identity.token.api.SigningKeyAdminApi;
import com.vsp.identity.token.application.SigningKeyService;
import com.vsp.identity.token.domain.KeyRotationTimings;
import com.vsp.identity.token.domain.KeyVaultPort;
import com.vsp.identity.token.domain.SigningKeyRepository;
import com.vsp.identity.token.infrastructure.jwt.DatabaseSigningKeyProvider;
import com.vsp.identity.token.infrastructure.persistence.JdbcSigningKeyRepository;
import com.vsp.identity.token.infrastructure.scheduling.SigningKeyRotationJob;
import com.vsp.identity.token.infrastructure.vault.VaultTokenSource;
import com.vsp.identity.token.infrastructure.vault.VaultTransitClient;
import com.vsp.identity.token.infrastructure.vault.VaultTransitJwsSigner;
import com.vsp.identity.token.api.TokenApi;
import com.vsp.identity.token.application.TokenService;
import com.vsp.identity.token.domain.AccessTokenIssuerPort;
import com.vsp.identity.token.domain.StaffClaimsPort;
import com.vsp.identity.token.infrastructure.rbac.RbacStaffClaimsAdapter;
import com.vsp.identity.token.domain.RefreshTokenStorePort;
import com.vsp.identity.token.infrastructure.jwt.LocalSigningKeyProvider;
import com.vsp.identity.token.infrastructure.jwt.NimbusAccessTokenIssuer;
import com.vsp.identity.token.infrastructure.jwt.SigningKeyProvider;
import com.vsp.identity.token.infrastructure.redis.RedisRefreshTokenStore;

/**
 * Nơi duy nhất ghép port với adapter và tạo use case. Domain/application không có annotation Spring (AU-xx),
 * nên bean được khai báo tường minh ở đây thay vì quét component.
 * TODO(deployment-profile): tách identity-auth / identity-token / identity-admin bằng profile (CLAUDE.md mục 3).
 */
@Configuration
public class IdentityBeans {

    /**
     * Real time for security (tokens, OTP, sessions, SSO, rate limits, caches, ULIDs). Business timestamps that should
     * follow the VSP system clock in test environments inject {@code @Qualifier("businessClock")} instead
     * ({@code shared.infrastructure.time.ClockConfig}).
     */
    @Bean
    @Primary
    Clock clock() {
        return Clock.systemUTC();
    }

    @Bean
    UnitOfWorkPort unitOfWork(TransactionTemplate template) {
        return new SpringUnitOfWork(template);
    }

    @Bean
    PiiCipherPort piiCipher(IdentityProperties props) {
        return new AesGcmPiiCipher(props.pii().encryptionKeyBase64(), props.pii().blindIndexKeyBase64(),
                props.pii().keyVersion());
    }

    @Bean
    RateLimiterPort rateLimiter(StringRedisTemplate redis, Clock clock,
                                @Value("${identity.rate-limit.expected-instances:1}") int expectedInstances,
                                @Value("${identity.rate-limit.max-local-keys:100000}") int maxLocalKeys) {
        return new RedisRateLimiter(redis, clock, expectedInstances, maxLocalKeys);
    }

    @Bean
    OutboxPort outbox(JdbcClient jdbc, JsonMapper json, Clock clock) {
        return new JdbcOutboxAdapter(jdbc, json, clock);
    }

    @Bean
    OutboxRelay outboxRelay(JdbcClient jdbc, KafkaTemplate<String, String> kafka, TransactionTemplate tx,
                            IdentityProperties props, MeterRegistry meters) {
        return new OutboxRelay(jdbc, kafka, tx, props.env(), meters);
    }

    // ---- policy
    @Bean
    TenantRepository tenantRepository(JdbcClient jdbc) {
        return new JdbcTenantRepository(jdbc);
    }

    @Bean
    TenantApi tenantApi(TenantRepository repository, Clock clock) {
        return new TenantQueryService(repository, clock, Duration.ofSeconds(60));
    }

    @Bean
    PolicyParserPort policyParser() {
        return new YamlPolicyParser();
    }

    @Bean
    TenantPolicyRepository tenantPolicyRepository(JdbcClient jdbc, PolicyParserPort parser) {
        return new JdbcTenantPolicyRepository(jdbc, parser);
    }

    @Bean
    PolicyQueryService policyApi(TenantPolicyRepository repository, TenantApi tenants, Clock clock) {
        return new PolicyQueryService(repository, tenants, clock, Duration.ofSeconds(60));
    }

    @Bean
    PolicyAdminApi policyAdminApi(TenantPolicyRepository repository, PolicyParserPort parser, TenantApi tenants,
                                  PolicyQueryService policies, OutboxPort outbox, UnitOfWorkPort uow,
                                  @Qualifier("businessClock") Clock businessClock) {
        return new PolicyAdminService(repository, parser, tenants, policies, outbox, uow, businessClock);
    }

    // ---- account
    @Bean
    UserAccountRepository userAccountRepository(JdbcClient jdbc) {
        return new JdbcUserAccountRepository(jdbc);
    }

    @Bean
    AccountErasureApi accountErasureApi(UserAccountRepository repository, CredentialApi credentials,
                                        FederationApi federation, SessionApi sessions, DeviceApi devices,
                                        OutboxPort outbox, UnitOfWorkPort uow,
                                        @Qualifier("businessClock") Clock businessClock) {
        return new AccountErasureService(repository, credentials, federation, sessions, devices, outbox, uow,
                businessClock);
    }

    // TODO(deployment-profile): consumer này thuộc identity-admin (mục 3.1).
    @Bean
    PiiErasedListener piiErasedListener(AccountErasureApi erasure, JsonMapper json) {
        return new PiiErasedListener(erasure, json);
    }

    // TODO(deployment-profile): consumer này thuộc identity-admin (mục 3.1).
    @Bean
    PosShiftClosedListener posShiftClosedListener(SessionApi sessions, JsonMapper json) {
        return new PosShiftClosedListener(sessions, json);
    }

    /**
     * Mọi consumer: thử lại lỗi tạm thời với thời gian chờ tăng dần (1s, 2s, ... tối đa 30s, tổng 2 phút) rồi đẩy
     * sang {@code <topic>.dlt}. Message sai định dạng ({@link IllegalArgumentException}) vào DLT ngay.
     */
    @Bean
    CommonErrorHandler kafkaErrorHandler(KafkaTemplate<String, String> kafka) {
        var recoverer = new DeadLetterPublishingRecoverer(kafka,
                (record, ex) -> new TopicPartition(record.topic() + ".dlt", -1));
        var backOff = new ExponentialBackOff(1_000, 2.0);
        backOff.setMaxInterval(30_000);
        backOff.setMaxElapsedTime(120_000);
        var handler = new DefaultErrorHandler(recoverer, backOff);
        handler.addNotRetryableExceptions(IllegalArgumentException.class);
        return handler;
    }

    @Bean
    AccountService accountApi(UserAccountRepository repository, TenantApi tenants, PiiCipherPort cipher,
                              ConsentCatalogPort consentCatalog, OutboxPort outbox, UnitOfWorkPort uow,
                              SessionApi sessions, IdentityProperties props, Clock clock) {
        return new AccountService(repository, tenants, cipher, consentCatalog, outbox, uow, sessions, clock,
                props.customer() == null || props.customer().consentCheckEnabled());
    }

    @Bean
    com.vsp.identity.account.api.CustomerAdminApi customerAdminApi(
            UserAccountRepository repository, com.vsp.identity.account.api.AccountApi accounts, TenantApi tenants,
            PiiCipherPort cipher, FederationApi federation, OutboxPort outbox, UnitOfWorkPort uow,
            @Qualifier("businessClock") Clock businessClock,
            @org.springframework.beans.factory.annotation.Value("${identity.customer-tenant:ticket-customer}")
            String customerTenant) {
        return new com.vsp.identity.account.application.CustomerAdminService(repository, accounts, tenants, cipher,
                federation, outbox, uow, businessClock, customerTenant);
    }

    @Bean
    ConsentCatalogPort consentCatalog(IdentityProperties props, Clock clock) {
        var customer = props.customer();
        if (customer != null && !customer.consentCheckEnabled()) {
            // TODO(consent-catalog): tạm tắt đối chiếu consent, không cần danh mục.
            return new StaticConsentCatalog(List.of());
        }
        if (customer != null && customer.baseUrl() != null && !customer.baseUrl().isBlank()) {
            // TODO(mtls): gắn SSL bundle của service để gọi customer-service bằng mTLS (CLAUDE.md mục 8.3).
            var factory = new SimpleClientHttpRequestFactory();
            factory.setConnectTimeout(Duration.ofSeconds(1));
            factory.setReadTimeout(Duration.ofSeconds(2));
            RestClient client = RestClient.builder().baseUrl(customer.baseUrl()).requestFactory(factory)
                    .requestInterceptor(com.vsp.identity.shared.infrastructure.web.TraceIdFilter.propagation())
                    .build();
            return new CachingConsentCatalog(new HttpConsentCatalog(client), clock, Duration.ofMinutes(5),
                    Duration.ofHours(1));
        }
        if (customer != null && customer.consents() != null && !customer.consents().isEmpty()) {
            return new StaticConsentCatalog(customer.consents().stream()
                    .map(p -> new ConsentPurpose(p.code(), p.required(), p.policyVersion())).toList());
        }
        throw new IllegalStateException(
                "Thiếu identity.customer.base-url (hoặc identity.customer.consents cho local): không có danh mục consent");
    }

    // ---- mfa
    @Bean
    OtpStorePort otpStore(StringRedisTemplate redis) {
        return new RedisOtpStore(redis);
    }

    @Bean
    OtpSenderPort otpSender(IdentityProperties props, OutboxPort outbox, UnitOfWorkPort uow, Clock clock) {
        if (props.sms() == null || "log".equals(props.sms().provider())) {
            return new LoggingOtpSender();
        }
        if ("kafka".equals(props.sms().provider())) {
            var n = props.notification();
            return new NotificationOtpSender(outbox, uow, clock, props.env(),
                    n == null || n.sourceService() == null ? "identity_service" : n.sourceService());
        }
        throw new IllegalStateException("Nhà cung cấp SMS chưa được cài đặt: " + props.sms().provider());
    }

    @Bean
    MfaApi mfaApi(OtpStorePort store, OtpSenderPort sender, PiiCipherPort cipher, RateLimiterPort limiter,
                  IdentityProperties props, Clock clock) {
        OtpPolicy d = OtpPolicy.defaults();
        int maxAttempts = props.otp() != null && props.otp().maxAttempts() != null
                ? props.otp().maxAttempts() : d.maxAttempts();
        Duration ttl = props.otp() != null && props.otp().ttl() != null ? props.otp().ttl() : d.ttl();
        var otp = props.otp();
        OtpChannels channels = new OtpChannels(
                otp != null && otp.phoneChannels() != null ? otp.phoneChannels() : OtpChannels.DEFAULTS.phone(),
                otp != null && otp.emailChannels() != null ? otp.emailChannels() : OtpChannels.DEFAULTS.email());
        return new OtpService(store, sender, cipher, limiter, new OtpPolicy(d.length(), ttl, maxAttempts,
                d.resendCooldown(), d.maxSendsPerHour(), d.lockDuration()), channels, clock);
    }

    // ---- session
    @Bean
    SessionRepository sessionRepository(JdbcClient jdbc) {
        return new JdbcSessionRepository(jdbc);
    }

    @Bean
    SessionDenylistPort sessionDenylist(StringRedisTemplate redis) {
        return new RedisSessionDenylist(redis);
    }

    @Bean
    SessionApi sessionApi(SessionRepository repository, SessionDenylistPort denylist, OutboxPort outbox,
                          UnitOfWorkPort uow, Clock clock, SessionPolicyPort policies) {
        return new SessionService(repository, denylist, outbox, uow, clock, TokenService.ACCESS_TTL, policies);
    }

    @Bean
    SessionPolicyPort sessionPolicies(PolicyApi policies) {
        return new RealmSessionPolicyAdapter(policies);
    }

    // ---- token
    /**
     * Vault Transit giữ khoá ký ({@code identity.signing.provider=vault}). {@code identity.vault.auth}: {@code token}
     * (dev, biến {@code IDENTITY_VAULT_TOKEN}) hoặc {@code kubernetes} (service account token của pod).
     */
    @Bean
    @ConditionalOnProperty(name = "identity.signing.provider", havingValue = "vault")
    VaultTransitClient vaultTransitClient(@Value("${identity.vault.uri}") String uri,
                                          @Value("${identity.vault.auth:token}") String auth,
                                          @Value("${identity.vault.token:}") String token,
                                          @Value("${identity.vault.kubernetes.role:identity-service}") String role,
                                          @Value("${identity.vault.kubernetes.mount:kubernetes}") String authMount,
                                          @Value("${identity.vault.kubernetes.token-path:"
                                                  + "/var/run/secrets/kubernetes.io/serviceaccount/token}")
                                          String serviceAccountToken,
                                          @Value("${identity.vault.transit-mount:identity-transit}") String mount,
                                          @Value("${identity.vault.key-prefix:identity-jwt-}") String keyPrefix,
                                          Clock clock) {
        var factory = new SimpleClientHttpRequestFactory();
        // Ký nằm trên đường cấp token (login, refresh): Vault treo thì trả 503 nhanh.
        factory.setConnectTimeout(Duration.ofSeconds(1));
        factory.setReadTimeout(Duration.ofSeconds(2));
        RestClient http = RestClient.builder().baseUrl(uri).requestFactory(factory).build();
        VaultTokenSource tokens = switch (auth) {
            case "token" -> VaultTokenSource.fixed(token);
            case "kubernetes" -> VaultTokenSource.kubernetes(http, authMount, role,
                    java.nio.file.Path.of(serviceAccountToken), clock);
            default -> throw new IllegalStateException("identity.vault.auth phải là token hoặc kubernetes");
        };
        return new VaultTransitClient(http, tokens, mount, keyPrefix);
    }

    @Bean
    SigningKeyRepository signingKeyRepository(JdbcClient jdbc) {
        return new JdbcSigningKeyRepository(jdbc);
    }

    @Bean
    KeyRotationTimings keyRotationTimings(@Value("${identity.signing.refresh-seconds:30}") long refreshSeconds,
                                          @Value("${identity.signing.rotate-every-days:90}") long rotateEveryDays) {
        return KeyRotationTimings.of(Duration.ofSeconds(refreshSeconds), Duration.ofDays(rotateEveryDays));
    }

    /**
     * {@code identity.signing.provider}: {@code local} (mặc định, khoá sinh lúc khởi động, chỉ cho máy dev) hoặc
     * {@code vault} (bảng {@code signing_key}, ký bằng Vault Transit, có xoay khoá).
     */
    @Bean
    SigningKeyProvider signingKeyProvider(IdentityProperties props,
                                          @Value("${identity.signing.provider:local}") String provider,
                                          @Value("${identity.signing.refresh-seconds:30}") long refreshSeconds,
                                          ObjectProvider<VaultTransitClient> vault, SigningKeyRepository repository,
                                          TenantApi tenants, Clock clock) {
        if ("vault".equals(provider)) {
            VaultTransitClient client = vault.getObject();
            return new DatabaseSigningKeyProvider(repository, tenants, ref -> new VaultTransitJwsSigner(client, ref),
                    clock, Duration.ofSeconds(refreshSeconds));
        }
        if (!"local".equals(provider)) {
            throw new IllegalStateException("identity.signing.provider phải là local hoặc vault");
        }
        return new LocalSigningKeyProvider(props.jwt() != null && props.jwt().keyId() != null
                ? props.jwt().keyId() : "local-1");
    }

    @Bean
    SigningKeyAdminApi signingKeyAdminApi(SigningKeyRepository repository, ObjectProvider<VaultTransitClient> vault,
                                          TenantApi tenants, OutboxPort outbox, UnitOfWorkPort uow, Clock clock,
                                          KeyRotationTimings timings) {
        VaultTransitClient client = vault.getIfAvailable();
        KeyVaultPort keyVault = client != null ? client : tenantCode -> {
            throw new DomainException(IdentityError.DEPENDENCY_UNAVAILABLE,
                    "Xoay khoá cần identity.signing.provider=vault");
        };
        return new SigningKeyService(repository, keyVault, tenants, outbox, uow, clock, timings);
    }

    // TODO(deployment-profile): job này thuộc identity-admin (mục 3.1).
    @Bean
    @ConditionalOnProperty(name = "identity.signing.provider", havingValue = "vault")
    SigningKeyRotationJob signingKeyRotationJob(SigningKeyAdminApi keys) {
        return new SigningKeyRotationJob(keys);
    }

    @Bean
    AccessTokenIssuerPort accessTokenIssuer(SigningKeyProvider keys) {
        return new NimbusAccessTokenIssuer(keys);
    }

    @Bean
    RefreshTokenStorePort refreshTokenStore(StringRedisTemplate redis, JsonMapper json) {
        return new RedisRefreshTokenStore(redis, json);
    }

    @Bean
    TokenApi tokenApi(AccessTokenIssuerPort issuer, StaffClaimsPort staffClaims, RefreshTokenStorePort store,
                      SessionApi sessions, TenantApi tenants, OutboxPort outbox, UnitOfWorkPort uow, Clock clock) {
        return new TokenService(issuer, staffClaims, store, sessions, tenants, outbox, uow, clock);
    }

    // TODO(deployment-profile): job này thuộc identity-admin (mục 3.1).
    @Bean
    PendingMfaLockJob pendingMfaLockJob(RbacApi rbac, PolicyApi policies,
                                        @Value("${identity.staff-tenant:ticket-staff}") String staffTenant) {
        return new PendingMfaLockJob(rbac, policies, staffTenant);
    }

    // TODO(deployment-profile): job này thuộc identity-admin (mục 3.1).
    @Bean
    RoleRequestExpiryJob roleRequestExpiryJob(RbacApi rbac,
                                              @Value("${identity.jobs.expire-role-request.ttl:7d}") Duration ttl) {
        return new RoleRequestExpiryJob(rbac, ttl);
    }

    // TODO(deployment-profile): job này thuộc identity-admin (mục 3.1).
    @Bean
    RecertificationReminderJob recertificationReminderJob(
            RbacApi rbac, @Value("${identity.staff-tenant:ticket-staff}") String staffTenant,
            @Value("${identity.jobs.recertify-reminder.every:180d}") Duration every,
            @Value("${identity.jobs.recertify-reminder.batch-size:1000}") int batchSize) {
        return new RecertificationReminderJob(rbac, staffTenant, every, batchSize);
    }

    // TODO(deployment-profile): job này thuộc identity-admin (mục 3.1).
    @Bean
    InactiveAccountDisableJob inactiveAccountDisableJob(
            AccountApi accounts, @Value("${identity.staff-tenant:ticket-staff}") String staffTenant,
            @Value("${identity.jobs.disable-inactive.inactive-for:90d}") Duration inactiveFor,
            @Value("${identity.jobs.disable-inactive.batch-size:500}") int batchSize) {
        return new InactiveAccountDisableJob(accounts, staffTenant, inactiveFor, batchSize);
    }

    // TODO(deployment-profile): job này thuộc identity-admin (mục 3.1).
    @Bean
    SessionPurgeJob sessionPurgeJob(SessionApi sessions,
                                    @Value("${identity.jobs.session-purge.retention:90d}") Duration retention,
                                    @Value("${identity.jobs.session-purge.anonymize-after:365d}") Duration anonymizeAfter,
                                    @Value("${identity.jobs.session-purge.batch-size:5000}") int batchSize,
                                    @Value("${identity.jobs.session-purge.max-batches:200}") int maxBatches) {
        return new SessionPurgeJob(sessions, retention, anonymizeAfter, batchSize, maxBatches);
    }

    @Bean
    StaffClaimsPort staffClaims(RbacApi rbac) {
        return new RbacStaffClaimsAdapter(rbac);
    }

    // ---- credential
    @Bean
    CredentialRepository credentialRepository(JdbcClient jdbc) {
        return new JdbcCredentialRepository(jdbc);
    }

    @Bean
    PasswordHasherPort passwordHasher() {
        return new Argon2PasswordHasher();
    }

    @Bean
    LoginThrottlePort loginThrottle(StringRedisTemplate redis) {
        return new RedisLoginThrottle(redis);
    }

    /** {@code hash-concurrency}: số lần băm Argon2id đồng thời tối đa mỗi pod (mặc định bằng số core). */
    @Bean
    CredentialApi credentialApi(CredentialRepository repository, PasswordHasherPort hasher, LoginThrottlePort throttle,
                                UnitOfWorkPort uow, Clock clock,
                                @Value("${identity.credential.hash-concurrency:0}") int hashConcurrency) {
        int permits = hashConcurrency > 0 ? hashConcurrency : Runtime.getRuntime().availableProcessors();
        return new CredentialService(repository, hasher, throttle, uow, clock, permits);
    }

    // ---- auth
    @Bean
    AuthApi authApi(AccountService accounts, MfaApi mfa, CredentialApi credentials, SessionApi sessions, TokenApi tokens, TenantApi tenants,
                    PolicyApi policies, RateLimiterPort limiter, RegistrationTicketPort tickets,
                    MfaChallengeStorePort mfaChallenges, DeviceTrustPort devices, OutboxPort outbox, UnitOfWorkPort uow,
                    Clock clock) {
        return new AuthService(accounts, mfa, credentials, sessions, tokens, tenants, policies, limiter, tickets, mfaChallenges, devices, outbox, uow, clock);
    }

    @Bean
    IdentifierChangeApi identifierChangeApi(AccountApi accounts, MfaApi mfa, RateLimiterPort limiter, Clock clock) {
        return new IdentifierChangeService(accounts, mfa, limiter, clock);
    }

    @Bean
    MfaChallengeStorePort mfaChallengeStore(StringRedisTemplate redis) {
        return new RedisMfaChallengeStore(redis);
    }

    @Bean
    DeviceTrustPort deviceTrust(StringRedisTemplate redis, Clock clock) {
        return new RedisDeviceTrustStore(redis, clock);
    }

    @Bean
    RegistrationTicketPort registrationTicketStore(StringRedisTemplate redis) {
        return new RedisRegistrationTicketStore(redis);
    }

    // ---- rbac
    @Bean
    ApplicationRepository applicationRepository(JdbcClient jdbc) {
        return new JdbcApplicationRepository(jdbc);
    }

    @Bean
    RoleRepository roleRepository(JdbcClient jdbc) {
        return new JdbcRoleRepository(jdbc);
    }

    @Bean
    RbacRepository rbacRepository(JdbcClient jdbc, JsonMapper json) {
        return new JdbcRbacRepository(jdbc, json);
    }

    @Bean
    com.vsp.identity.shared.port.GroupMappingPort groupMappingPort(JdbcClient jdbc) {
        return new com.vsp.identity.staffbroker.infrastructure.persistence.JdbcGroupMappingAdapter(jdbc);
    }

    @Bean
    com.vsp.identity.rbac.api.RoleCatalogApi roleCatalogApi(RoleRepository roles, JdbcClient jdbc,
            com.vsp.identity.rbac.domain.PermissionRepository permissions, RbacRepository assignments,
            ApplicationRepository applications, TenantApi tenants,
            com.vsp.identity.shared.port.GroupMappingPort groupMappings, OutboxPort outbox, UnitOfWorkPort uow,
            Clock clock) {
        return new com.vsp.identity.rbac.application.RoleCatalogService(roles,
                new com.vsp.identity.rbac.infrastructure.persistence.JdbcRoleCatalogRepository(jdbc), permissions,
                assignments,
                applications, tenants, groupMappings, outbox, uow, clock);
    }

    @Bean
    com.vsp.identity.rbac.domain.PermissionRepository permissionRepository(JdbcClient jdbc) {
        return new com.vsp.identity.rbac.infrastructure.persistence.JdbcPermissionRepository(jdbc);
    }

    @Bean
    RbacApi rbacApi(RoleRepository roles, RbacRepository repository, ApplicationRepository applications,
                    com.vsp.identity.rbac.domain.PermissionRepository permissionCatalog, TenantApi tenants, PolicyApi policies, SessionApi sessions, AccountApi accounts,
                    OutboxPort outbox, UnitOfWorkPort uow, Clock clock) {
        return new RbacService(roles, repository, applications, permissionCatalog, tenants, policies, sessions, accounts, outbox, uow,
                clock);
    }

    @Bean
    AppAccessApi appAccessApi(RoleRepository roles, RbacRepository repository, ApplicationRepository applications,
                              TenantApi tenants) {
        return new AppAccessService(roles, repository, applications, tenants);
    }

    // ---- federation, staffbroker (SSO nhân viên qua authentik)
    @Bean
    FederationRepository federationRepository(JdbcClient jdbc, JsonMapper json) {
        return new JdbcFederationRepository(jdbc, json);
    }

    @Bean
    FederationApi federationApi(FederationRepository repository, TenantApi tenants) {
        return new FederationService(repository, tenants);
    }

    @Bean
    OidcClientPort oidcClient(OidcClientApi oidc) {
        return new FederatedOidcClient(oidc);
    }

    /**
     * Client OIDC dùng chung. Secret theo IdP: authentik dùng {@code identity.sso.client-secret}, đối tác dùng
     * {@code identity.partner.client-secrets.<KÊNH>}. TODO(vault): đọc theo {@code idp_config.client_secret_ref}.
     */
    @Bean
    OidcClientApi oidcClientApi(@Value("${identity.sso.client-secret:}") String ssoSecret, IdentityProperties props) {
        Map<String, String> partnerSecrets = props.partner() == null || props.partner().clientSecrets() == null
                ? Map.of() : props.partner().clientSecrets();
        return new NimbusOidcClient(idp -> "PARTNER_OIDC".equals(idp.providerCode())
                ? partnerSecrets.get(idp.channelCode()) : ssoSecret);
    }

    @Bean
    SsoStorePort ssoStore(StringRedisTemplate redis) {
        return new RedisSsoStore(redis);
    }

    @Bean
    StaffProfileRepository staffProfileRepository(JdbcClient jdbc) {
        return new JdbcStaffProfileRepository(jdbc);
    }

    @Bean
    com.vsp.identity.shared.port.StaffRefPort staffRefPort(JdbcClient jdbc, PiiCipherPort cipher) {
        return new com.vsp.identity.staffbroker.infrastructure.persistence.JdbcStaffRefAdapter(jdbc, cipher);
    }

    @Bean
    GroupRoleMappingRepository groupRoleMappingRepository(JdbcClient jdbc) {
        return new JdbcGroupRoleMappingRepository(jdbc);
    }

    @Bean
    StaffBrokerApi staffBrokerApi(@Value("${identity.staff-tenant:ticket-staff}") String staffTenant,
                                  @Value("${identity.sso.redirect-uri:http://localhost:8080/backoffice/v1/auth/sso/callback}")
                                  String redirectUri,
                                  FederationApi federation, AccountApi accounts, RbacApi rbac, SessionApi sessions,
                                  TokenApi tokens, TenantApi tenants, PolicyApi policies, OidcClientPort oidc,
                                  SsoStorePort store,
                                  StaffProfileRepository profiles, GroupRoleMappingRepository groupMappings,
                                  PiiCipherPort cipher, OutboxPort outbox, UnitOfWorkPort uow, Clock clock) {
        return new StaffBrokerService(staffTenant, redirectUri, federation, accounts, rbac, sessions, tokens,
                tenants, policies, oidc, store, profiles, groupMappings, cipher, outbox, uow, clock);
    }

    /**
     * CHỈ máy dev: seed nhân viên admin có mật khẩu khi khai {@code IDENTITY_SEED_STAFF_ADMIN_CODE},
     * {@code _NAME}, {@code _PASSWORD} (xem {@code LocalStaffAdminSeeder} trong {@code staffbroker.infrastructure.local}).
     */
    @Bean
    @org.springframework.context.annotation.Profile("local")
    @ConditionalOnProperty("identity.seed.staff-admin.code")
    com.vsp.identity.staffbroker.infrastructure.local.LocalStaffAdminSeeder localStaffAdminSeeder(StaffProfileRepository profiles, StaffDirectoryApi directory,
                                                AccountApi accounts, CredentialApi credentials, UnitOfWorkPort uow,
                                                @Value("${identity.seed.staff-admin.code}") String code,
                                                @Value("${identity.seed.staff-admin.name:Quản trị local}") String name,
                                                @Value("${identity.seed.staff-admin.password}") String password) {
        return new com.vsp.identity.staffbroker.infrastructure.local.LocalStaffAdminSeeder(profiles, directory, accounts, credentials, uow, code, name, password);
    }

    /**
     * {@code counts-as-mfa}: coi đăng nhập mật khẩu nhân viên như đã MFA (kích hoạt vai trò chờ MFA, {@code acr=2}).
     * CHỈ bật ở máy dev ({@code application-local.yml}).
     */
    @Bean
    com.vsp.identity.staffbroker.api.StaffPasswordAuthApi staffPasswordAuthApi(
            @Value("${identity.staff-tenant:ticket-staff}") String staffTenant,
            @Value("${identity.staff-password.counts-as-mfa:false}") boolean countsAsMfa,
            StaffProfileRepository profiles, CredentialApi credentials, AccountApi accounts, RbacApi rbac,
            SessionApi sessions, TokenApi tokens, TenantApi tenants, PolicyApi policies, RateLimiterPort rateLimiter,
            OutboxPort outbox, UnitOfWorkPort uow, Clock clock, org.springframework.core.env.Environment environment) {
        com.vsp.identity.shared.infrastructure.config.LocalOnlyFlag.require("identity.staff-password.counts-as-mfa",
                countsAsMfa, environment);
        if (countsAsMfa) {
            org.slf4j.LoggerFactory.getLogger(IdentityBeans.class).warn(
                    "identity.staff-password.counts-as-mfa=true: đăng nhập mật khẩu nhân viên được coi như MFA, chỉ dùng ở máy dev");
        }
        return new com.vsp.identity.staffbroker.application.StaffPasswordAuthService(staffTenant, countsAsMfa,
                profiles, credentials, accounts, rbac, sessions, tokens, tenants, policies, rateLimiter, outbox, uow,
                clock);
    }

    @Bean
    StaffDirectoryApi staffDirectoryApi(@Value("${identity.staff-tenant:ticket-staff}") String staffTenant,
                                        StaffProfileRepository profiles, AccountApi accounts, RbacApi rbac,
                                        FederationApi federation, PiiCipherPort cipher,
                                        com.vsp.identity.shared.port.StaffRefPort staffRefs, OutboxPort outbox,
                                        UnitOfWorkPort uow, Clock clock) {
        return new StaffDirectoryService(staffTenant, profiles, accounts, rbac, federation, cipher, staffRefs, outbox,
                uow, clock);
    }

    /**
     * Đối chiếu nhân viên với authentik ({@code identity_staff_reconcile}), chỉ khi
     * {@code identity.sso.reconcile.enabled=true}. Token API authentik: TODO(vault).
     */
    @Bean
    @ConditionalOnProperty(name = "identity.sso.reconcile.enabled", havingValue = "true")
    StaffReconcileApi staffReconcileApi(@Value("${identity.staff-tenant:ticket-staff}") String staffTenant,
                                        @Value("${identity.sso.reconcile.api-url:}") String apiUrl,
                                        @Value("${identity.sso.reconcile.api-token:}") String apiToken,
                                        @Value("${identity.sso.reconcile.subject-field:uid}") String subjectField,
                                        @Value("${identity.sso.reconcile.max-disable-per-run:20}") int maxDisable,
                                        FederationApi federation, AccountApi accounts, JsonMapper json) {
        var factory = new SimpleClientHttpRequestFactory();
        factory.setConnectTimeout(Duration.ofSeconds(2));
        factory.setReadTimeout(Duration.ofSeconds(10));
        var directory = new AuthentikUserDirectory(RestClient.builder().requestFactory(factory).build(), json, apiUrl,
                apiToken, subjectField);
        return new StaffReconcileService(staffTenant, federation, accounts, directory, maxDisable);
    }

    // TODO(deployment-profile): job này thuộc identity-admin (mục 3.1).
    @Bean
    @ConditionalOnProperty(name = "identity.sso.reconcile.enabled", havingValue = "true")
    StaffReconcileJob staffReconcileJob(StaffReconcileApi reconcile) {
        return new StaffReconcileJob(reconcile);
    }

    // ---- đăng nhập mạng xã hội
    @Bean
    SocialTokenVerifierPort socialTokenVerifier(IdentityProperties props) throws java.net.MalformedURLException {
        var social = props.social();
        return new NimbusSocialTokenVerifier(Map.of(
                "GOOGLE", socialProvider(social == null ? null : social.google(),
                        "https://www.googleapis.com/oauth2/v3/certs",
                        Set.of("https://accounts.google.com", "accounts.google.com"), false),
                "APPLE", socialProvider(social == null ? null : social.apple(), "https://appleid.apple.com/auth/keys",
                        Set.of("https://appleid.apple.com"), true)));
    }

    private static NimbusSocialTokenVerifier.ProviderConfig socialProvider(IdentityProperties.SocialProvider config,
                                                                           String defaultJwks, Set<String> issuers,
                                                                           boolean nonceHashed)
            throws java.net.MalformedURLException {
        Set<String> audiences = config == null || config.clientIds() == null ? Set.of()
                : config.clientIds().stream().map(String::trim).filter(s -> !s.isEmpty())
                        .collect(java.util.stream.Collectors.toUnmodifiableSet());
        String jwks = config == null || config.jwksUri() == null || config.jwksUri().isBlank()
                ? defaultJwks : config.jwksUri();
        // Nimbus cache JWKS và tự tải lại khi gặp kid lạ (khoá provider xoay).
        var keys = com.nimbusds.jose.jwk.source.JWKSourceBuilder
                .<com.nimbusds.jose.proc.SecurityContext>create(java.net.URI.create(jwks).toURL())
                .retrying(true).build();
        return new NimbusSocialTokenVerifier.ProviderConfig(issuers, audiences, nonceHashed, keys);
    }

    @Bean
    SocialFlowStorePort socialFlowStore(StringRedisTemplate redis) {
        return new RedisSocialFlowStore(redis);
    }

    @Bean
    SocialLoginApi socialLoginApi(SocialTokenVerifierPort verifier, SocialFlowStorePort store, AccountApi accounts,
                                  FederationApi federation, MfaApi mfa, SessionApi sessions, TokenApi tokens,
                                  TenantApi tenants, DeviceTrustPort devices, RateLimiterPort limiter,
                                  OutboxPort outbox, UnitOfWorkPort uow, Clock clock) {
        return new SocialLoginService(verifier, store, accounts, federation, mfa, sessions, tokens, tenants, devices,
                limiter, outbox, uow, clock);
    }

    // ---- webview đối tác
    @Bean
    PartnerFlowStorePort partnerFlowStore(StringRedisTemplate redis) {
        return new RedisPartnerFlowStore(redis);
    }

    @Bean
    PartnerLoginApi partnerLoginApi(OidcClientApi oidc, PartnerFlowStorePort store, FederationApi federation,
                                    AccountApi accounts, SessionApi sessions, TokenApi tokens, TenantApi tenants,
                                    PolicyApi policies, DeviceTrustPort devices, RateLimiterPort limiter,
                                    OutboxPort outbox, UnitOfWorkPort uow, Clock clock, IdentityProperties props) {
        String redirectUri = props.partner() == null ? null : props.partner().redirectUri();
        return new PartnerLoginService(oidc, store, federation, accounts, sessions, tokens, tenants, policies, devices,
                limiter,
                outbox, uow, clock, redirectUri);
    }

    // ---- khoá gắn thiết bị (mục 7.3)
    @Bean
    DeviceRepository deviceRepository(JdbcClient jdbc) {
        return new JdbcDeviceRepository(jdbc);
    }

    @Bean
    DeviceChallengeStorePort deviceChallengeStore(StringRedisTemplate redis) {
        return new RedisDeviceChallengeStore(redis);
    }

    @Bean
    DeviceKeyVerifierPort deviceKeyVerifier() {
        return new JcaDeviceKeyVerifier();
    }

    @Bean
    DeviceApi deviceApi(DeviceRepository repository, DeviceChallengeStorePort challenges,
                        DeviceKeyVerifierPort verifier, SessionApi sessions, OutboxPort outbox, UnitOfWorkPort uow,
                        Clock clock) {
        return new DeviceService(repository, challenges, verifier, sessions, outbox, uow, clock);
    }

    @Bean
    DeviceKeyAuthApi deviceKeyAuthApi(DeviceApi devices, AccountApi accounts, SessionApi sessions, TokenApi tokens,
                                      TenantApi tenants, DeviceTrustPort deviceTrust, RateLimiterPort limiter,
                                      OutboxPort outbox, UnitOfWorkPort uow, Clock clock) {
        return new DeviceKeyAuthService(devices, accounts, sessions, tokens, tenants, deviceTrust, limiter, outbox,
                uow, clock);
    }
}
