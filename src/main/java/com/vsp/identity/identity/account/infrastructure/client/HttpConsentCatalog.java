package com.vsp.identity.account.infrastructure.client;

import java.util.List;
import org.slf4j.Logger;
import org.slf4j.LoggerFactory;
import org.springframework.core.ParameterizedTypeReference;
import org.springframework.web.client.RestClient;
import com.vsp.identity.account.domain.ConsentCatalogPort;
import com.vsp.identity.account.domain.ConsentPurpose;
import com.vsp.identity.shared.kernel.DomainException;
import com.vsp.identity.shared.kernel.IdentityError;

/** Đọc danh mục consent từ customer-service: {@code GET /internal/v1/consent-purposes} (mTLS cấu hình ở RestClient). */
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
            LOG.warn("Không lấy được danh mục consent từ customer-service: {}", e.getClass().getSimpleName());
            throw new DomainException(IdentityError.DEPENDENCY_UNAVAILABLE);
        }
    }
}
