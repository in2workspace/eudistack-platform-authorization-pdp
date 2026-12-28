package com.eudistack.authorization.pdp.engine;

import com.eudistack.authorization.pdp.ActionRequest;
import com.eudistack.authorization.pdp.AuthorizationPdp;
import com.eudistack.authorization.pdp.Caller;
import com.eudistack.authorization.pdp.Decision;
import com.eudistack.authorization.pdp.DenialReason;
import com.eudistack.authorization.pdp.Power;
import com.eudistack.authorization.pdp.Resource;
import com.eudistack.authorization.pdp.Scope;
import com.eudistack.authorization.pdp.UserTypes;
import com.eudistack.authorization.pdp.matrix.MatrixSnapshot;
import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.Nested;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.params.ParameterizedTest;
import org.junit.jupiter.params.provider.CsvSource;
import org.junit.jupiter.params.provider.ValueSource;

import java.util.Arrays;
import java.util.List;

import static com.eudistack.authorization.pdp.Fixtures.OTHER_ORG;
import static com.eudistack.authorization.pdp.Fixtures.OWN_ORG;
import static com.eudistack.authorization.pdp.Fixtures.TENANT;
import static com.eudistack.authorization.pdp.Fixtures.caller;
import static com.eudistack.authorization.pdp.Fixtures.organizationAdmin;
import static com.eudistack.authorization.pdp.Fixtures.organizationAdminPower;
import static com.eudistack.authorization.pdp.Fixtures.pdp;
import static com.eudistack.authorization.pdp.Fixtures.platformAdmin;
import static com.eudistack.authorization.pdp.Fixtures.platformMatrix;
import static com.eudistack.authorization.pdp.Fixtures.snapshot;
import static com.eudistack.authorization.pdp.Fixtures.subject;
import static com.eudistack.authorization.pdp.Fixtures.tenantAdmin;
import static com.eudistack.authorization.pdp.Fixtures.tenantAdminPower;
import static com.eudistack.authorization.pdp.Fixtures.user;
import static org.assertj.core.api.Assertions.assertThat;

class UserTypeDecisionTest {

    private final AuthorizationPdp pdp = pdp(platformMatrix());

    private Decision decide(Caller caller, String actionId, String resourceOrganization) {
        Resource resource = resourceOrganization == null ? null : new Resource("process-1", resourceOrganization);
        return pdp.decide(new ActionRequest(subject(caller), actionId, resource));
    }

    @Nested
    @DisplayName("Recognition")
    class Recognizing {

        @Test
        void decide_severalPowers_takesTheFirstTypeOfTheRecognitionOrder() {
            // Arrange
            Caller caller = caller(TENANT, organizationAdminPower(TENANT), tenantAdminPower(TENANT));

            // Act
            Decision decision = decide(caller, "K2", null);

            // Assert
            assertThat(decision.userType()).isEqualTo(UserTypes.TENANT_ADMIN);
            assertThat(decision.recognizedPower()).isEqualTo(tenantAdminPower(TENANT));
        }

        @ParameterizedTest
        @CsvSource({
                "Organization, Onboarding, Execute",
                "organization, onboarding, Execute",
                "organization, Onboarding, execute"
        })
        void decide_powerInAnotherCase_isNotRecognized(String type, String function, String action) {
            // Arrange
            Caller caller = caller(TENANT, Power.of(type, TENANT, function, action));

            // Act
            Decision decision = decide(caller, "C1", null);

            // Assert
            assertThat(decision.userType()).isEqualTo(UserTypes.USER);
            assertThat(decision.allowed()).isFalse();
        }

        @Test
        void decide_emptyNullOrIncompletePowers_readsAsUserWithoutFailing() {
            // Arrange
            Caller caller = new Caller(null, OWN_ORG, TENANT, Arrays.asList(
                    null,
                    new Power(null, null, null, null),
                    new Power("organization", TENANT, "Onboarding", Arrays.asList((String) null))));

            // Act
            Decision decision = decide(caller, "C1", null);

            // Assert
            assertThat(decision.userType()).isEqualTo(UserTypes.USER);
            assertThat(decision.reason()).isEqualTo(DenialReason.INSUFFICIENT_PERMISSION);
        }

        @Test
        void decide_noPowerList_readsAsUser() {
            // Arrange
            Caller caller = new Caller(null, OWN_ORG, TENANT, null);

            // Act
            Decision decision = decide(caller, "C1", null);

            // Assert
            assertThat(decision.userType()).isEqualTo(UserTypes.USER);
        }
    }

    @Nested
    @DisplayName("Scope on resources")
    class Scopes {

        @ParameterizedTest
        @ValueSource(strings = {"R1", "E7", "R2", "C1"})
        void decide_resourceWithoutOrganization_isOutOfScopeForTheOrganizationAdmin(String actionId) {
            // Arrange
            ActionRequest request = new ActionRequest(subject(organizationAdmin()), actionId,
                    new Resource("process-1", null));

            // Act
            Decision decision = pdp.decide(request);

            // Assert
            assertThat(decision.reason()).isEqualTo(DenialReason.OUT_OF_SCOPE);
        }

        @Test
        void decide_listingWithoutResourceId_allowsTheOrganizationAdmin() {
            // Arrange
            ActionRequest request = new ActionRequest(subject(organizationAdmin()), "C1", new Resource(null, null));

            // Act
            Decision decision = pdp.decide(request);

            // Assert
            assertThat(decision.allowed()).isTrue();
            assertThat(decision.scope()).isEqualTo(Scope.OWN_ORGANIZATION);
        }

        @Test
        void decide_resourceWithoutOrganization_stillAllowsTheTenantAdmin() {
            // Arrange
            ActionRequest request = new ActionRequest(subject(tenantAdmin()), "R1", new Resource("process-1", null));

            // Act
            Decision decision = pdp.decide(request);

            // Assert
            assertThat(decision.allowed()).isTrue();
        }

        @ParameterizedTest
        @ValueSource(strings = {"R1", "E7", "R2", "C1"})
        void decide_organizationAdminOnItsOwnOrganization_allows(String actionId) {
            // Arrange
            Caller caller = organizationAdmin();

            // Act
            Decision decision = decide(caller, actionId, OWN_ORG);

            // Assert
            assertThat(decision.allowed()).isTrue();
            assertThat(decision.reason()).isNull();
            assertThat(decision.scope()).isEqualTo(Scope.OWN_ORGANIZATION);
            assertThat(decision.evaluatedPower()).isEqualTo(organizationAdminPower(TENANT));
            assertThat(decision.resource()).isEqualTo(new Resource("process-1", OWN_ORG));
        }

        @ParameterizedTest
        @ValueSource(strings = {"R1", "E7", "R2", "C1"})
        void decide_organizationAdminOnAnotherOrganization_deniesAsOutOfScope(String actionId) {
            // Arrange
            Caller caller = organizationAdmin();

            // Act
            Decision decision = decide(caller, actionId, OTHER_ORG);

            // Assert
            assertThat(decision.reason()).isEqualTo(DenialReason.OUT_OF_SCOPE);
            assertThat(decision.userType()).isEqualTo(UserTypes.ORGANIZATION_ADMIN);
        }

        @Test
        void decide_listingWithoutResourceOrganization_allowsWithTheScopeToNarrowBy() {
            // Arrange
            Caller caller = organizationAdmin();

            // Act
            Decision decision = decide(caller, "C1", null);

            // Assert
            assertThat(decision.allowed()).isTrue();
            assertThat(decision.scope()).isEqualTo(Scope.OWN_ORGANIZATION);
        }

        @Test
        void decide_ownScopeForCallerWithoutOrganization_denies() {
            // Arrange
            Caller caller = new Caller(null, null, TENANT, List.of(organizationAdminPower(TENANT)));

            // Act
            Decision decision = decide(caller, "R1", OWN_ORG);

            // Assert
            assertThat(decision.reason()).isEqualTo(DenialReason.OUT_OF_SCOPE);
        }

        @ParameterizedTest
        @ValueSource(strings = {"R1", "E7", "R2", "C1", "K2", "T1"})
        void decide_tenantAdmin_reachesAnyOrganization(String actionId) {
            // Arrange
            Caller caller = tenantAdmin();

            // Act
            Decision decision = decide(caller, actionId, OTHER_ORG);

            // Assert
            assertThat(decision.allowed()).isTrue();
            assertThat(decision.securityAction()).isFalse();
        }

        @ParameterizedTest
        @ValueSource(strings = {"E1", "R1", "R2", "E7", "C1", "C2", "K1", "K2"})
        void decide_userWithoutPowers_denies(String actionId) {
            // Arrange
            Caller caller = user();

            // Act
            Decision decision = decide(caller, actionId, null);

            // Assert
            assertThat(decision.reason()).isEqualTo(DenialReason.INSUFFICIENT_PERMISSION);
        }

        @Test
        void decide_personAndSystemWithTheSamePowers_getTheSameDecision() {
            // Arrange
            Caller person = new Caller("person", OWN_ORG, TENANT, List.of(organizationAdminPower(TENANT)));
            Caller system = new Caller("system", OWN_ORG, TENANT, List.of(organizationAdminPower(TENANT)));

            // Act
            Decision first = decide(person, "R1", OWN_ORG);
            Decision second = decide(system, "R1", OWN_ORG);

            // Assert
            assertThat(first).usingRecursiveComparison().ignoringFields("caller").isEqualTo(second);
        }

        @Test
        void decide_unknownAction_denies() {
            // Arrange
            Caller caller = tenantAdmin();

            // Act
            Decision decision = decide(caller, "ZZ", null);

            // Assert
            assertThat(decision.reason()).isEqualTo(DenialReason.UNKNOWN_ACTION);
        }
    }

    @Nested
    @DisplayName("Platform administrator and required powers")
    class Platform {

        @ParameterizedTest
        @ValueSource(strings = {"R1", "C1", "K2", "E4"})
        void decide_platformAdminInsideATenant_allowsAsASecurityAction(String actionId) {
            // Arrange
            Caller caller = platformAdmin(TENANT);

            // Act
            Decision decision = decide(caller, actionId, OTHER_ORG);

            // Assert
            assertThat(decision.allowed()).isTrue();
            assertThat(decision.securityAction()).isTrue();
            assertThat(decision.crossTenantView()).isFalse();
        }

        @ParameterizedTest
        @ValueSource(strings = {"R1", "E7", "R2", "K2", "E1"})
        void decide_platformAdminWritingFromThePlatformTenant_denies(String actionId) {
            // Arrange
            Caller caller = platformAdmin("platform");

            // Act
            Decision decision = decide(caller, actionId, null);

            // Assert
            assertThat(decision.reason()).isEqualTo(DenialReason.PLATFORM_TENANT_READ_ONLY);
        }

        @Test
        void decide_platformAdminReadingFromThePlatformTenant_seesEveryTenant() {
            // Arrange
            Caller caller = platformAdmin("platform");

            // Act
            Decision decision = decide(caller, "C1", null);

            // Assert
            assertThat(decision.allowed()).isTrue();
            assertThat(decision.crossTenantView()).isTrue();
            assertThat(decision.securityAction()).isFalse();
        }

        @Test
        void decide_configuredPlatformTenant_isTheReadOnlyOne() {
            // Arrange
            MatrixSnapshot snapshot = snapshot(platformMatrix());
            AuthorizationPdp custom = new MatrixAuthorizationPdp(() -> snapshot, "hq");

            // Act
            Decision decision = custom.decide(new ActionRequest(subject(platformAdmin("hq")), "K2", null));

            // Assert
            assertThat(decision.reason()).isEqualTo(DenialReason.PLATFORM_TENANT_READ_ONLY);
        }

        @Test
        void decide_requiredPowerMissing_namesTheMissingPower() {
            // Arrange
            Caller caller = tenantAdmin();

            // Act
            Decision decision = decide(caller, "A2", null);

            // Assert
            assertThat(decision.reason()).isEqualTo(DenialReason.MISSING_REQUIRED_POWER);
            assertThat(decision.evaluatedPower()).isEqualTo(Power.of("organization", TENANT, "Audit", "Read"));
        }

        @Test
        void decide_powerExemptUserType_doesNotNeedTheRequiredPower() {
            // Arrange
            Caller caller = platformAdmin(TENANT);

            // Act
            Decision decision = decide(caller, "A2", null);

            // Assert
            assertThat(decision.allowed()).isTrue();
        }

        @Test
        void decide_auditRecordingSystem_cannotQueryTheAudit() {
            // Arrange
            Caller caller = caller(TENANT, Power.of("organization", "EUDISTACK", "Audit", "Write"));

            // Act
            Decision record = decide(caller, "A1", null);
            Decision query = decide(caller, "A2", null);

            // Assert
            assertThat(record.allowed()).isTrue();
            assertThat(query.allowed()).isFalse();
        }
    }
}
