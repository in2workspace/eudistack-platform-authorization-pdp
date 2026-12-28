package com.eudistack.authorization.pdp.engine;

import com.eudistack.authorization.pdp.AuthorizationPdp;
import com.eudistack.authorization.pdp.Caller;
import com.eudistack.authorization.pdp.PermittedAction;
import com.eudistack.authorization.pdp.Power;
import com.eudistack.authorization.pdp.PowerDomain;
import com.eudistack.authorization.pdp.Scope;
import com.eudistack.authorization.pdp.Subject;
import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.Nested;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.params.ParameterizedTest;
import org.junit.jupiter.params.provider.CsvSource;

import java.util.List;

import static com.eudistack.authorization.pdp.Fixtures.TENANT;
import static com.eudistack.authorization.pdp.Fixtures.caller;
import static com.eudistack.authorization.pdp.Fixtures.domeMatrix;
import static com.eudistack.authorization.pdp.Fixtures.organizationAdmin;
import static com.eudistack.authorization.pdp.Fixtures.pdp;
import static com.eudistack.authorization.pdp.Fixtures.platformAdmin;
import static com.eudistack.authorization.pdp.Fixtures.subject;
import static com.eudistack.authorization.pdp.Fixtures.tenantAdmin;
import static com.eudistack.authorization.pdp.Fixtures.user;
import static org.assertj.core.api.Assertions.assertThat;

class CapabilityQueriesTest {

    private final AuthorizationPdp pdp = pdp(domeMatrix());

    private List<String> actionIds(Caller caller) {
        return pdp.permittedActions(subject(caller)).stream().map(PermittedAction::actionId).toList();
    }

    @Nested
    @DisplayName("What the caller can do")
    class PermittedActions {

        @Test
        void permittedActions_tenantAdmin_listsTheMatrixActionsOfItsType() {
            // Arrange
            Caller caller = tenantAdmin();

            // Act
            List<String> actions = actionIds(caller);

            // Assert
            assertThat(actions).containsExactlyInAnyOrder("E1", "E2", "E3", "E5", "E7", "E8", "E10", "C1", "C2",
                    "R1", "R2", "I1", "K1", "K2", "T1");
        }

        @Test
        void permittedActions_organizationAdmin_givesItsOwnOrganizationScope() {
            // Arrange
            Caller caller = organizationAdmin();

            // Act
            List<PermittedAction> actions = pdp.permittedActions(subject(caller));

            // Assert
            assertThat(actions).containsExactlyInAnyOrder(
                    new PermittedAction("E1", Scope.OWN_ORGANIZATION),
                    new PermittedAction("E7", Scope.OWN_ORGANIZATION),
                    new PermittedAction("E8", Scope.ALLOW),
                    new PermittedAction("C1", Scope.OWN_ORGANIZATION),
                    new PermittedAction("C2", Scope.OWN_ORGANIZATION),
                    new PermittedAction("R1", Scope.OWN_ORGANIZATION),
                    new PermittedAction("R2", Scope.OWN_ORGANIZATION),
                    new PermittedAction("I1", Scope.OWN_ORGANIZATION));
        }

        @Test
        void permittedActions_platformAdminFromThePlatformTenant_listsOnlyReads() {
            // Arrange
            Caller caller = platformAdmin("platform");

            // Act
            List<String> actions = actionIds(caller);

            // Assert
            assertThat(actions).containsExactlyInAnyOrder("E8", "C1", "C2", "I1", "K1", "A2");
        }

        @Test
        void permittedActions_userWithoutPowers_isEmpty() {
            // Arrange
            Caller caller = user();

            // Act
            List<String> actions = actionIds(caller);

            // Assert
            assertThat(actions).isEmpty();
        }

        @Test
        void permittedActions_readOnlyUser_listsTheReadActions() {
            // Arrange
            Caller caller = caller(TENANT, Power.of("organization", TENANT, "CustomerCare", "Read"));

            // Act
            List<String> actions = actionIds(caller);

            // Assert
            assertThat(actions).containsExactlyInAnyOrder("C1", "C2", "I1", "K1");
        }

        @Test
        void permittedActions_tokenOfAnotherTenant_isEmpty() {
            // Arrange
            Subject subject = new Subject(TENANT, PowerDomain.notConfigured(), platformAdmin("globex"));

            // Act
            List<PermittedAction> actions = pdp.permittedActions(subject);

            // Assert
            assertThat(actions).isEmpty();
        }
    }

    @Nested
    @DisplayName("What the caller can grant")
    class CanGrant {

        @ParameterizedTest
        @CsvSource({
                // domain, type, function, action, organization admin, tenant admin, platform admin
                "acme,      organization, Audit,         Read,           false, true,  true",
                "EUDISTACK, organization, System,        Administration, false, false, true",
                "acme,      domain,       Audit,         Read,           true,  true,  true",
                "acme,      domain,       Legal,         Attest,         false, true,  true",
                "acme,      domain,       Certification, Read,           false, true,  true",
                "acme,      domain,       Marketing,     Read,           true,  true,  true",
                "acme,      organization, CustomerCare,  Read,           false, true,  true",
                "acme,      organization, Onboarding,    Execute,        false, false, true"
        })
        void canGrant_power_matchesTheGrantRules(String domain, String type, String function, String action,
                boolean organizationAdmin, boolean tenantAdmin, boolean platformAdmin) {
            // Arrange
            Power power = Power.of(type, domain, function, action);

            // Act
            boolean byOrganization = pdp.canGrant(subject(organizationAdmin()), power);
            boolean byTenant = pdp.canGrant(subject(tenantAdmin()), power);
            boolean byPlatform = pdp.canGrant(subject(platformAdmin(TENANT)), power);

            // Assert
            assertThat(byOrganization).isEqualTo(organizationAdmin);
            assertThat(byTenant).isEqualTo(tenantAdmin);
            assertThat(byPlatform).isEqualTo(platformAdmin);
        }

        @Test
        void canGrant_userWithoutPowers_cannotGrantEvenAFreePower() {
            // Arrange
            Power power = Power.of("domain", TENANT, "Marketing", "Read");

            // Act
            boolean result = pdp.canGrant(subject(user()), power);

            // Assert
            assertThat(result).isFalse();
        }

        @Test
        void canGrant_tokenOfAnotherTenant_isFalse() {
            // Arrange
            Subject subject = new Subject(TENANT, PowerDomain.notConfigured(), platformAdmin("globex"));

            // Act
            boolean result = pdp.canGrant(subject, Power.of("domain", TENANT, "Marketing", "Read"));

            // Assert
            assertThat(result).isFalse();
        }
    }
}
