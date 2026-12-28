package com.eudistack.authorization.pdp.engine;

import com.eudistack.authorization.pdp.ActionRequest;
import com.eudistack.authorization.pdp.AuthorizationPdp;
import com.eudistack.authorization.pdp.Caller;
import com.eudistack.authorization.pdp.Decision;
import com.eudistack.authorization.pdp.Power;
import com.eudistack.authorization.pdp.Resource;
import com.eudistack.authorization.pdp.Scope;
import com.eudistack.authorization.pdp.UserTypes;
import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.Nested;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.params.ParameterizedTest;
import org.junit.jupiter.params.provider.CsvSource;
import org.junit.jupiter.params.provider.ValueSource;

import static com.eudistack.authorization.pdp.Fixtures.OTHER_ORG;
import static com.eudistack.authorization.pdp.Fixtures.TENANT;
import static com.eudistack.authorization.pdp.Fixtures.caller;
import static com.eudistack.authorization.pdp.Fixtures.domeMatrix;
import static com.eudistack.authorization.pdp.Fixtures.organizationAdmin;
import static com.eudistack.authorization.pdp.Fixtures.pdp;
import static com.eudistack.authorization.pdp.Fixtures.subject;
import static com.eudistack.authorization.pdp.Fixtures.with;
import static org.assertj.core.api.Assertions.assertThat;

class ReadOnlyDecisionTest {

    private static final Power TENANT_WIDE = Power.of("organization", TENANT, "CustomerCare", "Read");
    private static final Power OWN_ONLY = Power.of("domain", TENANT, "CustomerCare", "Read");

    private final AuthorizationPdp pdp = pdp(domeMatrix());

    private Decision decide(Caller caller, String actionId, String resourceOrganization) {
        return pdp.decide(new ActionRequest(subject(caller), actionId,
                new Resource(null, resourceOrganization)));
    }

    @Nested
    @DisplayName("Read-only powers")
    class ReadOnly {

        @ParameterizedTest
        @ValueSource(strings = {"C1", "C2", "I1", "K1"})
        void decide_organizationTypePower_readsTheWholeTenant(String actionId) {
            // Arrange
            Caller caller = caller(TENANT, TENANT_WIDE);

            // Act
            Decision decision = decide(caller, actionId, OTHER_ORG);

            // Assert
            assertThat(decision.allowed()).isTrue();
            assertThat(decision.scope()).isEqualTo(Scope.ANY_ORGANIZATION);
            assertThat(decision.userType()).isEqualTo(UserTypes.USER);
            assertThat(decision.recognizedPower()).isNull();
            assertThat(decision.evaluatedPower()).isEqualTo(TENANT_WIDE);
            assertThat(decision.crossTenantView()).isFalse();
        }

        @ParameterizedTest
        @CsvSource({"C1, true", "C2, true", "I1, true", "K1, false"})
        void decide_domainTypePower_readsItsOrganizationButNotTheCatalogue(String actionId, boolean allowed) {
            // Arrange
            Caller caller = caller(TENANT, OWN_ONLY);

            // Act
            Decision own = decide(caller, actionId, null);
            Decision other = decide(caller, actionId, OTHER_ORG);

            // Assert
            assertThat(own.allowed()).isEqualTo(allowed);
            assertThat(other.allowed()).isFalse();
        }

        @ParameterizedTest
        @ValueSource(strings = {"E1", "E7", "R1", "R2", "K2"})
        void decide_actionThatWrites_isNeverOpened(String actionId) {
            // Arrange
            Caller caller = caller(TENANT, TENANT_WIDE);

            // Act
            Decision decision = decide(caller, actionId, null);

            // Assert
            assertThat(decision.allowed()).isFalse();
        }

        @ParameterizedTest
        @CsvSource({
                "organization, globex, CustomerCare, Read",
                "organization, acme,   customercare, Read",
                "organization, acme,   CustomerCare, read",
                "Organization, acme,   CustomerCare, Read",
                "domain,       acme,   Marketing,    Read"
        })
        void decide_powerNotExactlyListed_opensNothing(String type, String domain, String function, String action) {
            // Arrange
            Caller caller = caller(TENANT, Power.of(type, domain, function, action));

            // Act
            Decision decision = decide(caller, "C1", null);

            // Assert
            assertThat(decision.allowed()).isFalse();
        }

        @Test
        void decide_administratorWithAWiderReadOnlyPower_takesTheWiderScope() {
            // Arrange
            Caller caller = with(organizationAdmin(), TENANT_WIDE);

            // Act
            Decision query = decide(caller, "C1", OTHER_ORG);
            Decision revoke = decide(caller, "R1", OTHER_ORG);

            // Assert
            assertThat(query.allowed()).isTrue();
            assertThat(query.userType()).isEqualTo(UserTypes.ORGANIZATION_ADMIN);
            assertThat(query.evaluatedPower()).isEqualTo(TENANT_WIDE);
            assertThat(revoke.allowed()).isFalse();
        }

        @Test
        void decide_administratorWithANarrowerReadOnlyPower_keepsItsOwnPower() {
            // Arrange
            Caller caller = with(organizationAdmin(), OWN_ONLY);

            // Act
            Decision decision = decide(caller, "C1", null);

            // Assert
            assertThat(decision.evaluatedPower()).isEqualTo(decision.recognizedPower());
        }
    }
}
