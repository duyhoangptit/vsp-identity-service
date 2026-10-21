package vn.hsr.ticket.identity.arch;

import com.tngtech.archunit.core.domain.JavaClass;
import org.junit.jupiter.api.Test;
import org.springframework.modulith.core.ApplicationModules;
import vn.hsr.ticket.identity.IdentityServiceApplication;

/**
 * Kiểm tra ranh giới module (không vòng phụ thuộc, chỉ dùng gói api công khai).
 * IdentityBeans là composition root ghép mọi module nên được loại khỏi kiểm tra.
 */
class ModulithTest {

    @Test
    void cau_truc_module_hop_le() {
        ApplicationModules.of(IdentityServiceApplication.class, JavaClass.Predicates.simpleName("IdentityBeans"))
                .verify();
    }
}
