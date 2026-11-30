package com.vsp.identity.account.infrastructure.persistence;

import java.sql.ResultSet;
import java.sql.SQLException;
import java.sql.Timestamp;
import java.time.Instant;
import java.util.List;
import java.util.Optional;
import java.util.UUID;
import org.springframework.dao.DuplicateKeyException;
import org.springframework.dao.OptimisticLockingFailureException;
import org.springframework.jdbc.core.simple.JdbcClient;
import com.vsp.identity.account.domain.AccountStatus;
import com.vsp.identity.account.domain.IdentifierType;
import com.vsp.identity.account.domain.UserAccount;
import com.vsp.identity.account.domain.UserAccountRepository;
import com.vsp.identity.account.domain.UserIdentifier;
import com.vsp.identity.shared.kernel.DomainException;
import com.vsp.identity.shared.kernel.IdentityError;

/**
 * Cài đặt bằng JdbcClient (lệch baseline: baseline ghi bằng JPA). Chọn JdbcClient để giảm bề mặt chưa kiểm chứng
 * được khi chưa build được; chuyển sang JPA nếu ArchUnit/nhóm yêu cầu (CLAUDE.md mục 11).
 */
public class JdbcUserAccountRepository implements UserAccountRepository {

    private final JdbcClient jdbc;

    public JdbcUserAccountRepository(JdbcClient jdbc) {
        this.jdbc = jdbc;
    }

    @Override
    public UserAccount save(UserAccount a) {
        try {
            return doSave(a);
        } catch (DuplicateKeyException e) {
            // Hai request song song cùng SĐT/email (đăng ký hoặc đổi định danh): bản ghi sau đụng chỉ mục duy nhất.
            if (e.getMessage() != null && e.getMessage().contains("uq_user_identifier_value")) {
                throw new DomainException(IdentityError.IDENTIFIER_EXISTS);
            }
            throw e;
        }
    }

    private UserAccount doSave(UserAccount a) {
        int updated = jdbc.sql("""
                UPDATE identity.user_account
                SET status = :status, disabled_reason = :reason, disabled_note = :note, last_login_at = :lastLogin, deleted_at = :deletedAt,
                    updated_at = now(), version = version + 1
                WHERE id = :id AND version = :version
                """)
                .param("status", a.status().name()).param("reason", a.disabledReason()).param("note", a.disabledNote())
                .param("lastLogin", ts(a.lastLoginAt())).param("deletedAt", ts(a.deletedAt()))
                .param("id", a.id()).param("version", a.version()).update();
        if (updated == 0) {
            if (a.version() > 0 || exists(a.id())) {
                throw new OptimisticLockingFailureException("user_account " + a.id());
            }
            insert(a);
        }
        for (UserIdentifier i : a.identifiers()) {
            upsertIdentifier(a, i);
        }
        return findById(a.id()).orElseThrow();
    }

    @Override
    public java.util.Set<UUID> findIdsByStatus(int tenantId, String status) {
        return new java.util.HashSet<>(jdbc.sql("SELECT id FROM identity.user_account WHERE tenant_id = :t AND status = :s")
                .param("t", tenantId).param("s", status).query(UUID.class).list());
    }

    @Override
    public java.util.Map<UUID, AccountStatus> findStatuses(int tenantId, java.util.Collection<UUID> ids) {
        java.util.Map<UUID, AccountStatus> result = new java.util.HashMap<>();
        if (ids.isEmpty()) {
            return result;
        }
        jdbc.sql("SELECT id, status FROM identity.user_account WHERE tenant_id = :t AND id IN (:ids)")
                .param("t", tenantId).param("ids", List.copyOf(ids))
                .query((rs, n) -> result.put(rs.getObject("id", UUID.class),
                        AccountStatus.valueOf(rs.getString("status"))))
                .list();
        return result;
    }

    @Override
    public Optional<UserAccount> findById(UUID id) {
        return jdbc.sql("SELECT * FROM identity.user_account WHERE id = :id").param("id", id)
                .query((rs, n) -> map(rs)).optional();
    }

    @Override
    public Optional<UserAccount> findByIdentifier(int tenantId, IdentifierType type, byte[] valueHash) {
        return jdbc.sql("""
                SELECT a.* FROM identity.user_account a
                JOIN identity.user_identifier i ON i.user_id = a.id
                WHERE i.tenant_id = :tenant AND i.identifier_type = :type AND i.value_hash = :hash
                  AND i.deleted_at IS NULL
                """).param("tenant", tenantId).param("type", type.name()).param("hash", valueHash)
                .query((rs, n) -> map(rs)).optional();
    }

    @Override
    public List<UUID> findInactiveIds(int tenantId, Instant cutoff, int limit) {
        // Nhánh last_login_at dùng chỉ mục ix_user_account_last_login_at_active.
        return jdbc.sql("""
                SELECT id FROM identity.user_account
                WHERE tenant_id = :tenant AND status = 'ACTIVE'
                  AND (last_login_at < :cutoff OR (last_login_at IS NULL AND created_at < :cutoff))
                ORDER BY id LIMIT :limit
                """).param("tenant", tenantId).param("cutoff", ts(cutoff)).param("limit", limit)
                .query(UUID.class).list();
    }

    private boolean exists(UUID id) {
        return jdbc.sql("SELECT count(*) FROM identity.user_account WHERE id = :id").param("id", id)
                .query(Long.class).single() > 0;
    }

    private void insert(UserAccount a) {
        jdbc.sql("""
                INSERT INTO identity.user_account (id, tenant_id, status, disabled_reason, last_login_at, created_at)
                VALUES (:id, :tenant, :status, :reason, :lastLogin, :createdAt)
                """)
                .param("id", a.id()).param("tenant", a.tenantId()).param("status", a.status().name())
                .param("reason", a.disabledReason()).param("lastLogin", ts(a.lastLoginAt()))
                .param("createdAt", ts(a.createdAt())).update();
    }

    private void upsertIdentifier(UserAccount a, UserIdentifier i) {
        jdbc.sql("""
                INSERT INTO identity.user_identifier (id, tenant_id, user_id, identifier_type, value_hash, value_enc,
                                                      enc_key_version, is_primary, verified_at, deleted_at)
                VALUES (:id, :tenant, :user, :type, :hash, :enc, :keyVersion, :primary, :verifiedAt, :deletedAt)
                ON CONFLICT (id) DO UPDATE SET value_hash = EXCLUDED.value_hash, value_enc = EXCLUDED.value_enc,
                    enc_key_version = EXCLUDED.enc_key_version, verified_at = EXCLUDED.verified_at,
                    deleted_at = EXCLUDED.deleted_at
                """)
                .param("id", i.id()).param("tenant", a.tenantId()).param("user", a.id())
                .param("type", i.type().name()).param("hash", i.valueHash()).param("enc", i.valueEnc())
                .param("keyVersion", (short) i.encKeyVersion()).param("primary", i.isPrimary())
                .param("verifiedAt", ts(i.verifiedAt())).param("deletedAt", ts(i.deletedAt())).update();
    }

    private UserAccount map(ResultSet rs) throws SQLException {
        UUID id = rs.getObject("id", UUID.class);
        List<UserIdentifier> identifiers = jdbc.sql("SELECT * FROM identity.user_identifier WHERE user_id = :id")
                .param("id", id).query((r, n) -> new UserIdentifier(r.getObject("id", UUID.class),
                        IdentifierType.valueOf(r.getString("identifier_type")), r.getBytes("value_hash"),
                        r.getBytes("value_enc"), r.getInt("enc_key_version"), r.getBoolean("is_primary"),
                        instant(r.getTimestamp("verified_at")), instant(r.getTimestamp("deleted_at")))).list();
        return UserAccount.reconstitute(id, rs.getInt("tenant_id"), AccountStatus.valueOf(rs.getString("status")),
                rs.getString("disabled_reason"), rs.getString("disabled_note"), instant(rs.getTimestamp("last_login_at")),
                instant(rs.getTimestamp("created_at")), instant(rs.getTimestamp("deleted_at")),
                rs.getLong("version"), identifiers);
    }

    private static Timestamp ts(Instant i) {
        return i == null ? null : Timestamp.from(i);
    }

    private static Instant instant(Timestamp t) {
        return t == null ? null : t.toInstant();
    }
}
