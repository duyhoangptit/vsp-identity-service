package com.vsp.identity.account.infrastructure.client;

import java.util.List;
import com.vsp.identity.account.domain.ConsentCatalogPort;
import com.vsp.identity.account.domain.ConsentPurpose;

/** Danh mục cố định từ cấu hình, chỉ dùng cho local/dev khi chưa có customer-service. */
public class StaticConsentCatalog implements ConsentCatalogPort {

    private final List<ConsentPurpose> purposes;

    public StaticConsentCatalog(List<ConsentPurpose> purposes) {
        this.purposes = List.copyOf(purposes);
    }

    @Override
    public List<ConsentPurpose> activePurposes() {
        return purposes;
    }
}
