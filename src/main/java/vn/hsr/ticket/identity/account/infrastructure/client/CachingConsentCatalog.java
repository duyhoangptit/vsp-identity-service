package vn.hsr.ticket.identity.account.infrastructure.client;

import java.time.Clock;
import java.time.Duration;
import java.time.Instant;
import java.util.List;
import org.slf4j.Logger;
import org.slf4j.LoggerFactory;
import vn.hsr.ticket.identity.account.domain.ConsentCatalogPort;
import vn.hsr.ticket.identity.account.domain.ConsentPurpose;
import vn.hsr.ticket.identity.shared.kernel.DomainException;
import vn.hsr.ticket.identity.shared.kernel.IdentityError;

/**
 * Cache danh mục consent: làm mới sau {@code ttl}; nếu passenger lỗi thì dùng bản cũ tối đa {@code maxStale},
 * quá hạn đó (hoặc chưa có cache) thì fail-closed bằng DEPENDENCY_UNAVAILABLE.
 */
public class CachingConsentCatalog implements ConsentCatalogPort {

    private static final Logger LOG = LoggerFactory.getLogger(CachingConsentCatalog.class);

    private record Snapshot(List<ConsentPurpose> purposes, Instant fetchedAt) {
    }

    private final ConsentCatalogPort source;
    private final Clock clock;
    private final Duration ttl;
    private final Duration maxStale;
    private volatile Snapshot snapshot;

    public CachingConsentCatalog(ConsentCatalogPort source, Clock clock, Duration ttl, Duration maxStale) {
        this.source = source;
        this.clock = clock;
        this.ttl = ttl;
        this.maxStale = maxStale;
    }

    @Override
    public List<ConsentPurpose> activePurposes() {
        Snapshot current = snapshot;
        if (current != null && clock.instant().isBefore(current.fetchedAt().plus(ttl))) {
            return current.purposes();
        }
        return refresh();
    }

    private synchronized List<ConsentPurpose> refresh() {
        Snapshot current = snapshot;
        Instant now = clock.instant();
        if (current != null && now.isBefore(current.fetchedAt().plus(ttl))) {
            return current.purposes();
        }
        try {
            List<ConsentPurpose> fresh = source.activePurposes();
            snapshot = new Snapshot(fresh, now);
            return fresh;
        } catch (DomainException e) {
            if (e.error() == IdentityError.DEPENDENCY_UNAVAILABLE && current != null
                    && now.isBefore(current.fetchedAt().plus(maxStale))) {
                LOG.warn("Passenger không trả lời, dùng danh mục consent cũ");
                return current.purposes();
            }
            throw e;
        }
    }
}
