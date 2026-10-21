package vn.hsr.ticket.identity.account.infrastructure.client;

import java.util.List;
import org.slf4j.Logger;
import org.slf4j.LoggerFactory;
import org.springframework.core.ParameterizedTypeReference;
import org.springframework.web.client.RestClient;
import vn.hsr.ticket.identity.account.domain.ConsentCatalogPort;
import vn.hsr.ticket.identity.account.domain.ConsentPurpose;
import vn.hsr.ticket.identity.shared.kernel.DomainException;
import vn.hsr.ticket.identity.shared.kernel.IdentityError;

/** Đọc danh mục consent từ passenger: {@code GET /internal/v1/consent-purposes} (mTLS cấu hình ở RestClient). */
public class HttpConsentCatalog implements ConsentCatalogPort {

    private static final Logger LOG = LoggerFactory.getLogger(HttpConsentCatalog.class);

    record PurposeDto(String purposeCode, boolean required, String policyVersion) {
    }

    private final RestClient client;

    public HttpConsentCatalog(RestClient client) {
        this.client = client;
    }

    @Override
    public List<ConsentPurpose> activePurposes() {
        try {
            List<PurposeDto> body = client.get().uri("/internal/v1/consent-purposes").retrieve()
                    .body(new ParameterizedTypeReference<List<PurposeDto>>() { });
            if (body == null) {
                throw new IllegalStateException("phản hồi rỗng");
            }
            return body.stream().map(p -> new ConsentPurpose(p.purposeCode(), p.required(), p.policyVersion()))
                    .toList();
        } catch (RuntimeException e) {
            LOG.warn("Không lấy được danh mục consent từ passenger: {}", e.getClass().getSimpleName());
            throw new DomainException(IdentityError.DEPENDENCY_UNAVAILABLE);
        }
    }
}
