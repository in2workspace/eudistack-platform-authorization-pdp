package com.eudistack.authorization.pdp.engine;

import com.eudistack.authorization.pdp.AuthorizationPdp;
import com.eudistack.authorization.pdp.Caller;
import com.eudistack.authorization.pdp.DenialReason;
import com.eudistack.authorization.pdp.IssuanceDecision;
import com.eudistack.authorization.pdp.IssuanceRequest;
import com.eudistack.authorization.pdp.Power;
import com.eudistack.authorization.pdp.Resource;
import com.eudistack.authorization.pdp.Subject;
import com.eudistack.authorization.pdp.matrix.MatrixSnapshot;
import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.Nested;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.params.ParameterizedTest;
import org.junit.jupiter.params.provider.CsvSource;

import java.util.Arrays;
import java.util.List;
import java.util.concurrent.atomic.AtomicInteger;

import static com.eudistack.authorization.pdp.Fixtures.OTHER_ORG;
import static com.eudistack.authorization.pdp.Fixtures.OWN_ORG;
import static com.eudistack.authorization.pdp.Fixtures.TENANT;
import static com.eudistack.authorization.pdp.Fixtures.caller;
import static com.eudistack.authorization.pdp.Fixtures.domeMatrix;
import static com.eudistack.authorization.pdp.Fixtures.organizationAdmin;
import static com.eudistack.authorization.pdp.Fixtures.pdp;
import static com.eudistack.authorization.pdp.Fixtures.platformAdmin;
import static com.eudistack.authorization.pdp.Fixtures.snapshot;
import static com.eudistack.authorization.pdp.Fixtures.subject;
import static com.eudistack.authorization.pdp.Fixtures.tenantAdmin;
import static com.eudistack.authorization.pdp.Fixtures.user;
import static org.assertj.core.api.Assertions.assertThat;

class IssuanceDecisionTest {

    private static final String EMPLOYEE = "learcredential.employee.sd.1";
    private static final String LABEL = "gx:LabelCredential";

    private final AuthorizationPdp pdp = pdp(domeMatrix());

    private IssuanceDecision issue(Caller caller, String type, String organization, Power... powers) {
        return pdp.decideIssuance(new IssuanceRequest(subject(caller), type, organization,
                Arrays.asList(powers), "process-1"));
    }

    private static Caller certifier() {
        return caller(TENANT, Power.of("domain", TENANT, "Certification", "Attest"));
    }

    @Nested
    @DisplayName("Base actions")
    class BaseActions {

        @Test
        void decideIssuance_organizationAdminForItsOrganization_allowsWithE1() {
            // Arrange
            Caller caller = organizationAdmin();

            // Act
            IssuanceDecision result = issue(caller, EMPLOYEE, null);

            // Assert
            assertThat(result.allowed()).isTrue();
            assertThat(result.organizationIdentifier()).isEqualTo(OWN_ORG);
            assertThat(result.actionIds()).containsExactly("E1");
            assertThat(result.decision().actionId()).isEqualTo("E1");
            assertThat(result.decision().resource()).isEqualTo(new Resource("process-1", OWN_ORG));
        }

        @Test
        void decideIssuance_organizationAdminForAnotherOrganization_deniesOnE2() {
            // Arrange
            Caller caller = organizationAdmin();

            // Act
            IssuanceDecision result = issue(caller, EMPLOYEE, OTHER_ORG);

            // Assert
            assertThat(result.allowed()).isFalse();
            assertThat(result.decision().actionId()).isEqualTo("E2");
            assertThat(result.decision().reason()).isEqualTo(DenialReason.INSUFFICIENT_PERMISSION);
        }

        @Test
        void decideIssuance_tenantAdminForAnotherOrganization_allowsWithE1AndE2() {
            // Arrange
            Caller caller = tenantAdmin();

            // Act
            IssuanceDecision result = issue(caller, EMPLOYEE, OTHER_ORG);

            // Assert
            assertThat(result.allowed()).isTrue();
            assertThat(result.organizationIdentifier()).isEqualTo(OTHER_ORG);
            assertThat(result.actionIds()).containsExactly("E1", "E2");
        }

        @Test
        void decideIssuance_userWithoutPowers_denies() {
            // Arrange
            Caller caller = user();

            // Act
            IssuanceDecision result = issue(caller, EMPLOYEE, null);

            // Assert
            assertThat(result.decision().reason()).isEqualTo(DenialReason.INSUFFICIENT_PERMISSION);
        }

        @Test
        void decideIssuance_tokenOfAnotherTenant_denies() {
            // Arrange
            Caller caller = caller("globex");
            IssuanceRequest request = new IssuanceRequest(
                    new Subject(TENANT, null, caller), EMPLOYEE, null, null, null);

            // Act
            IssuanceDecision result = pdp.decideIssuance(request);

            // Assert
            assertThat(result.decision().reason()).isEqualTo(DenialReason.TENANT_MISMATCH);
            assertThat(result.actionIds()).containsExactly("E1");
        }

        @Test
        void decideIssuance_certificationWithoutItsPower_deniesEvenTheTenantAdmin() {
            // Arrange
            Caller caller = tenantAdmin();

            // Act
            IssuanceDecision result = issue(caller, LABEL, null);

            // Assert
            assertThat(result.decision().actionId()).isEqualTo("E6");
            assertThat(result.decision().reason()).isEqualTo(DenialReason.MISSING_REQUIRED_POWER);
        }

        @Test
        void decideIssuance_certifierWithoutAdministration_allowsTheCertification() {
            // Arrange
            Caller caller = certifier();

            // Act
            IssuanceDecision result = issue(caller, LABEL, null);

            // Assert
            assertThat(result.allowed()).isTrue();
            assertThat(result.actionIds()).containsExactly("E6");
            assertThat(result.decision().evaluatedPower())
                    .isEqualTo(Power.of("domain", TENANT, "Certification", "Attest"));
        }

        @Test
        void decideIssuance_certifierCarryingPowers_alsoNeedsE1() {
            // Arrange
            Caller caller = certifier();

            // Act
            IssuanceDecision result = issue(caller, LABEL, null, Power.of("domain", TENANT, "Marketing", "Read"));

            // Assert
            assertThat(result.decision().actionId()).isEqualTo("E1");
            assertThat(result.allowed()).isFalse();
        }
    }

    @Nested
    @DisplayName("Grant rules")
    class Grants {

        @ParameterizedTest
        @CsvSource({
                // type, domain, function, action, rule, organization admin, tenant admin, platform admin
                "organization, globex,    Onboarding,    Execute,        E9,  false, false, true",
                "organization, EUDISTACK, System,        Administration, E9,  false, false, true",
                "organization, acme,      Onboarding,    Execute,        E4,  false, false, true",
                "organization, acme,      onboarding,    execute,        E4,  false, false, true",
                "Organization, ACME,      Audit,         Read,           E10, false, true,  true",
                "organization, acme,      CustomerCare,  Read,           E10, false, true,  true",
                "domain,       acme,      Onboarding,    Execute,        E3,  false, true,  true",
                "Domain,       acme,      ONBOARDING,    Execute,        E3,  false, true,  true",
                "domain,       acme,      Certification, Read,           E5,  false, true,  true",
                "domain,       acme,      legal,         Attest,         E5,  false, true,  true",
                "domain,       acme,      Marketing,     Read,           E1,  true,  true,  true",
                "domain,       acme,      Audit,         Read,           E1,  true,  true,  true"
        })
        void decideIssuance_power_isJudgedByTheMostSpecificRule(String type, String domain, String function,
                String action, String rule, boolean organizationAdmin, boolean tenantAdmin, boolean platformAdmin) {
            // Arrange
            Power power = Power.of(type, domain, function, action);

            // Act
            IssuanceDecision byOrganization = issue(organizationAdmin(), EMPLOYEE, null, power);
            IssuanceDecision byTenant = issue(tenantAdmin(), EMPLOYEE, null, power);
            IssuanceDecision byPlatform = issue(platformAdmin(TENANT), EMPLOYEE, null, power);

            // Assert
            assertThat(byOrganization.actionIds()).contains(rule);
            assertThat(byOrganization.allowed()).isEqualTo(organizationAdmin);
            assertThat(byTenant.allowed()).isEqualTo(tenantAdmin);
            assertThat(byPlatform.allowed()).isEqualTo(platformAdmin);
        }

        @Test
        void decideIssuance_refusedPower_namesItAndItsRule() {
            // Arrange
            Power refused = Power.of("domain", TENANT, "Legal", "Attest");

            // Act
            IssuanceDecision result = issue(organizationAdmin(), EMPLOYEE, null,
                    Power.of("domain", TENANT, "Marketing", "Read"), refused);

            // Assert
            assertThat(result.decision().reason()).isEqualTo(DenialReason.GRANT_NOT_ALLOWED);
            assertThat(result.decision().actionId()).isEqualTo("E5");
            assertThat(result.decision().evaluatedPower()).isEqualTo(refused);
        }

        @Test
        void decideIssuance_severalActionsInOnePower_judgesEveryOne() {
            // Arrange
            Power power = Power.of("domain", TENANT, "Onboarding", "Read", "Execute");

            // Act
            IssuanceDecision result = issue(organizationAdmin(), EMPLOYEE, null, power);

            // Assert
            assertThat(result.decision().actionId()).isEqualTo("E3");
            assertThat(result.allowed()).isFalse();
        }

        @Test
        void decideIssuance_powerWithoutActions_isStillJudged() {
            // Arrange
            Power power = Power.of("domain", TENANT, "Legal");

            // Act
            IssuanceDecision result = issue(organizationAdmin(), EMPLOYEE, null, power);

            // Assert
            assertThat(result.decision().actionId()).isEqualTo("E5");
        }

        @ParameterizedTest
        @CsvSource({"tenant", "''", "other"})
        void decideIssuance_unsupportedPowerType_deniesEvenThePlatformAdmin(String type) {
            // Arrange
            Power power = Power.of(type, TENANT, "Marketing", "Read");

            // Act
            IssuanceDecision result = issue(platformAdmin(TENANT), EMPLOYEE, null, power);

            // Assert
            assertThat(result.decision().reason()).isEqualTo(DenialReason.UNSUPPORTED_POWER_TYPE);
            assertThat(result.decision().actionId()).isEqualTo("E1");
        }

        @Test
        void decideIssuance_nullPower_denies() {
            // Arrange
            Caller caller = platformAdmin(TENANT);

            // Act
            IssuanceDecision result = issue(caller, EMPLOYEE, null, (Power) null);

            // Assert
            assertThat(result.decision().reason()).isEqualTo(DenialReason.UNSUPPORTED_POWER_TYPE);
        }

        @Test
        void decideIssuance_platformPowerInATenantNamedLikeThePlatformDomain_isStillForeign() {
            // Arrange
            Caller caller = caller("EUDISTACK", Power.of("organization", "EUDISTACK", "Onboarding", "Execute"));

            // Act
            IssuanceDecision result = issue(caller, EMPLOYEE, null, Power.of(
                    "organization", "EUDISTACK", "System", "Administration"));

            // Assert
            assertThat(result.decision().actionId()).isEqualTo("E9");
            assertThat(result.allowed()).isFalse();
        }

        @Test
        void decideIssuance_platformAdminFromThePlatformTenant_cannotGrant() {
            // Arrange
            Caller caller = platformAdmin("platform");

            // Act
            IssuanceDecision result = issue(caller, EMPLOYEE, null, Power.of("domain", "platform", "Legal", "Read"));

            // Assert
            assertThat(result.decision().reason()).isEqualTo(DenialReason.PLATFORM_TENANT_READ_ONLY);
        }
    }

    @Nested
    @DisplayName("Snapshot")
    class Snapshot {

        @Test
        void decideIssuance_matrixReloadedMeanwhile_usesOneSnapshotForTheWholeDecision() {
            // Arrange
            MatrixSnapshot snapshot = snapshot(domeMatrix());
            AtomicInteger reads = new AtomicInteger();
            AuthorizationPdp counting = new MatrixAuthorizationPdp(() -> {
                reads.incrementAndGet();
                return snapshot;
            });

            // Act
            IssuanceDecision result = counting.decideIssuance(new IssuanceRequest(subject(tenantAdmin()), EMPLOYEE,
                    OTHER_ORG, List.of(Power.of("domain", TENANT, "Legal", "Read"),
                    Power.of("organization", TENANT, "Audit", "Read")), null));

            // Assert
            assertThat(reads).hasValue(1);
            assertThat(result.decision().matrixSha256()).isEqualTo(snapshot.sha256());
        }
    }
}
