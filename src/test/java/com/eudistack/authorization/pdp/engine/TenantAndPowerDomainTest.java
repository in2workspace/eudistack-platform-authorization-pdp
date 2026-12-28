package com.eudistack.authorization.pdp.engine;

import com.eudistack.authorization.pdp.ActionRequest;
import com.eudistack.authorization.pdp.AuthorizationPdp;
import com.eudistack.authorization.pdp.Caller;
import com.eudistack.authorization.pdp.Decision;
import com.eudistack.authorization.pdp.DenialReason;
import com.eudistack.authorization.pdp.Power;
import com.eudistack.authorization.pdp.PowerDomain;
import com.eudistack.authorization.pdp.Subject;
import com.eudistack.authorization.pdp.UserTypes;
import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.Nested;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.params.ParameterizedTest;
import org.junit.jupiter.params.provider.CsvSource;
import org.junit.jupiter.params.provider.NullAndEmptySource;
import org.junit.jupiter.params.provider.ValueSource;

import static com.eudistack.authorization.pdp.Fixtures.caller;
import static com.eudistack.authorization.pdp.Fixtures.organizationAdminPower;
import static com.eudistack.authorization.pdp.Fixtures.pdp;
import static com.eudistack.authorization.pdp.Fixtures.platformAdmin;
import static com.eudistack.authorization.pdp.Fixtures.platformMatrix;
import static com.eudistack.authorization.pdp.Fixtures.tenantAdmin;
import static com.eudistack.authorization.pdp.Fixtures.tenantAdminPower;
import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.assertThatThrownBy;

class TenantAndPowerDomainTest {

    private final AuthorizationPdp pdp = pdp(platformMatrix());

    private Decision decide(String tenant, PowerDomain powerDomain, Caller caller, String actionId) {
        return pdp.decide(new ActionRequest(new Subject(tenant, powerDomain, caller), actionId, null));
    }

    @Nested
    @DisplayName("Tenant")
    class Tenant {

        @ParameterizedTest
        @NullAndEmptySource
        @ValueSource(strings = {"globex", "  "})
        void decide_tokenOfAnotherOrNoTenant_deniesWithoutLookingAtThePowers(String tokenTenant) {
            // Arrange
            Caller caller = caller(tokenTenant, tenantAdminPower("acme"));

            // Act
            Decision decision = decide("acme", PowerDomain.notConfigured(), caller, "C1");

            // Assert
            assertThat(decision.allowed()).isFalse();
            assertThat(decision.reason()).isEqualTo(DenialReason.TENANT_MISMATCH);
            assertThat(decision.userType()).isNull();
            assertThat(decision.recognizedPower()).isNull();
            assertThat(decision.caller()).isSameAs(caller);
            assertThat(decision.matrixSha256()).isNotBlank();
        }

        @Test
        void decide_platformAdminWithTokenOfAnotherTenant_denies() {
            // Arrange
            Caller caller = platformAdmin("globex");

            // Act
            Decision decision = decide("acme", PowerDomain.notConfigured(), caller, "C1");

            // Assert
            assertThat(decision.reason()).isEqualTo(DenialReason.TENANT_MISMATCH);
        }

        @Test
        void decide_tokenTenantInAnotherCase_matches() {
            // Arrange
            Caller caller = caller("ACME", tenantAdminPower("acme"));

            // Act
            Decision decision = decide("acme", PowerDomain.notConfigured(), caller, "C1");

            // Assert
            assertThat(decision.allowed()).isTrue();
        }

        @ParameterizedTest
        @NullAndEmptySource
        void decide_tenantActionWithoutTenant_denies(String tenant) {
            // Arrange
            Caller caller = tenantAdmin();

            // Act
            Decision decision = decide(tenant, PowerDomain.notConfigured(), caller, "C1");

            // Assert
            assertThat(decision.reason()).isEqualTo(DenialReason.TENANT_MISMATCH);
        }

        @Test
        void decide_platformActionWithoutTenant_isDecidedByItsPower() {
            // Arrange
            Caller caller = caller(null, Power.of("organization", "EUDISTACK", "ops", "Read"));

            // Act
            Decision decision = decide(null, PowerDomain.notConfigured(), caller, "W1");

            // Assert
            assertThat(decision.allowed()).isTrue();
            assertThat(decision.userType()).isEqualTo(UserTypes.USER);
            assertThat(decision.securityAction()).isFalse();
        }
    }

    @Nested
    @DisplayName("Power domain")
    class Domain {

        @ParameterizedTest
        @CsvSource({
                "DOME,      DOME,      tenant_admin",
                "DOME,      dome,      tenant_admin",
                "DOME,      dome-dev2, user",
                ",          dome-dev2, tenant_admin",
                "'  ',      dome-dev2, tenant_admin",
                "EUDISTACK, dome-dev2, tenant_admin",
                "eudistack, EUDISTACK, user"
        })
        void decide_configuredPowerDomain_recognizesOnlyPowersOfTheEffectiveDomain(
                String configured, String powerOfDomain, String userType) {
            // Arrange
            Caller caller = caller("dome-dev2", tenantAdminPower(powerOfDomain));

            // Act
            Decision decision = decide("dome-dev2", PowerDomain.of(configured), caller, "K2");

            // Assert
            assertThat(decision.userType()).isEqualTo(userType);
        }

        @Test
        void decide_organizationAdminOfThePowerDomain_actsOnItsOrganization() {
            // Arrange
            Caller caller = caller("dome-dev2", organizationAdminPower("DOME"));

            // Act
            Decision decision = decide("dome-dev2", PowerDomain.of("DOME"), caller, "R1");

            // Assert
            assertThat(decision.allowed()).isTrue();
            assertThat(decision.powerDomain()).isEqualTo("DOME");
        }

        @Test
        void decide_unreadablePowerDomain_denies() {
            // Arrange
            Caller caller = tenantAdmin();

            // Act
            Decision decision = decide("acme", PowerDomain.unavailable(), caller, "C1");

            // Assert
            assertThat(decision.reason()).isEqualTo(DenialReason.POWER_DOMAIN_UNAVAILABLE);
        }

        @Test
        void decide_noPowerDomainGiven_readsAsUnreadableAndDenies() {
            // Arrange
            Caller caller = tenantAdmin();

            // Act
            Decision decision = decide("acme", null, caller, "C1");

            // Assert
            assertThat(decision.reason()).isEqualTo(DenialReason.POWER_DOMAIN_UNAVAILABLE);
        }

        @Test
        void powerDomain_configuredWithoutValue_isRejected() {
            // Arrange
            PowerDomain.State state = PowerDomain.State.CONFIGURED;

            // Act & Assert
            assertThatThrownBy(() -> new PowerDomain(state, " ")).isInstanceOf(IllegalArgumentException.class);
        }
    }
}
