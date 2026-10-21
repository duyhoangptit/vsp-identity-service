package vn.hsr.ticket.identity.arch;

import static com.tngtech.archunit.lang.syntax.ArchRuleDefinition.classes;
import static com.tngtech.archunit.lang.syntax.ArchRuleDefinition.noClasses;

import com.tngtech.archunit.core.importer.ImportOption;
import com.tngtech.archunit.junit.AnalyzeClasses;
import com.tngtech.archunit.junit.ArchTest;
import com.tngtech.archunit.core.domain.JavaClass;
import com.tngtech.archunit.lang.ArchCondition;
import com.tngtech.archunit.lang.ArchRule;
import com.tngtech.archunit.lang.ConditionEvents;
import com.tngtech.archunit.lang.SimpleConditionEvent;

/** Luật kiến trúc rút gọn từ baseline (AU-01..). Chưa chạy được khi chưa build; chạy bằng {@code mvn test}. */
@AnalyzeClasses(packages = "vn.hsr.ticket.identity", importOptions = ImportOption.DoNotIncludeTests.class)
class ArchitectureTest {

    private static final String PKG = "vn.hsr.ticket.identity";
    private static final java.util.List<String> MODULES = java.util.List.of("account", "auth", "credential", "device",
            "federation", "mfa", "policy", "rbac", "risk", "session", "staffbroker", "stepup", "token");

    @ArchTest
    static final ArchRule domain_khong_phu_thuoc_spring_hay_ha_tang = noClasses().that()
            .resideInAPackage("..domain..")
            .should().dependOnClassesThat().resideInAnyPackage("org.springframework..", "jakarta..", "..infrastructure..",
                    "com.nimbusds..", "tools.jackson..");

    @ArchTest
    static final ArchRule application_khong_phu_thuoc_ha_tang_hay_spring = noClasses().that()
            .resideInAPackage("..application..")
            .should().dependOnClassesThat().resideInAnyPackage("org.springframework..", "jakarta..",
                    "..infrastructure..", "com.nimbusds..", "tools.jackson..");

    @ArchTest
    static final ArchRule api_khong_phu_thuoc_application_hay_ha_tang = noClasses().that()
            .resideInAPackage("..api..")
            .should().dependOnClassesThat().resideInAnyPackage("..application..", "..infrastructure..");

    @ArchTest
    static final ArchRule goc_chi_chua_composition_root = classes().that()
            .resideInAPackage("vn.hsr.ticket.identity")
            .should().haveSimpleName("IdentityBeans").orShould().haveSimpleName("IdentityServiceApplication")
            .allowEmptyShould(true);

    @ArchTest
    static final ArchRule module_chi_dung_api_cua_module_khac = noClasses().that()
            .resideInAnyPackage(MODULES.stream().map(m -> PKG + "." + m + "..").toArray(String[]::new))
            .should(new ArchCondition<JavaClass>("phụ thuộc domain/application/infrastructure của module khác") {
                @Override
                public void check(JavaClass c, ConditionEvents events) {
                    String own = moduleOf(c.getPackageName());
                    c.getDirectDependenciesFromSelf().stream()
                            .map(d -> d.getTargetClass())
                            .filter(t -> t.getPackageName().startsWith(PKG + "."))
                            .filter(t -> !moduleOf(t.getPackageName()).equals(own))
                            .filter(t -> t.getPackageName().matches(".*\\.(domain|application|infrastructure)(\\..*)?"))
                            .filter(t -> !t.getPackageName().startsWith(PKG + ".shared.kernel"))
                            .forEach(t -> events.add(SimpleConditionEvent.violated(c,
                                    c.getName() + " phụ thuộc " + t.getName())));
                }
            });

    private static String moduleOf(String pkg) {
        String rest = pkg.substring(PKG.length() + 1);
        int i = rest.indexOf('.');
        return i < 0 ? rest : rest.substring(0, i);
    }
}
