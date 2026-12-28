package com.eudistack.authorization.pdp.matrix;

import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.Named;
import org.junit.jupiter.api.Nested;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.params.ParameterizedTest;
import org.junit.jupiter.params.provider.Arguments;
import org.junit.jupiter.params.provider.MethodSource;
import org.junit.jupiter.params.provider.ValueSource;

import java.nio.charset.StandardCharsets;
import java.util.List;
import java.util.stream.Stream;

import static com.eudistack.authorization.pdp.Fixtures.edit;
import static com.eudistack.authorization.pdp.Fixtures.platformMatrix;
import static com.eudistack.authorization.pdp.Fixtures.snapshot;
import static org.assertj.core.api.Assertions.assertThatThrownBy;

/** Every omission or misspelling that would open a permission is rejected, not read as "absent". */
class MatrixValidatorTest {

    private static final String ORG_ADMIN_RECOGNITION =
            "    recognized_by:\n      - { type: domain, domain: \"{tenant}\", function: Onboarding, action: Execute }\n";

    static Stream<Arguments> matricesThatWouldOpenAPermission() {
        return Stream.of(
                change("misspelt recognized_by",
                        "    recognized_by:\n      - { type: organization, domain: EUDISTACK",
                        "    recognised_by:\n      - { type: organization, domain: EUDISTACK"),
                change("misspelt requires_power", "    requires_power:", "    require_power:"),
                change("action without writes",
                        "  - id: R1\n    name: Revoke an attestation\n    writes: true\n",
                        "  - id: R1\n    name: Revoke an attestation\n"),
                change("action without a scope for one user type",
                        "    name: Revoke an attestation\n    writes: true\n    scope: { platform_admin: any_organization, "
                                + "tenant_admin: any_organization, organization_admin: own_organization, ",
                        "    name: Revoke an attestation\n    writes: true\n    scope: { platform_admin: any_organization, "
                                + "tenant_admin: any_organization, "),
                change("incomplete power pattern",
                        "domain: EUDISTACK, function: System, action: Administration", "domain: EUDISTACK, function: System"),
                change("platform administrator recognized by nothing",
                        "    recognized_by:\n      - { type: organization, domain: EUDISTACK, function: System, action: Administration }\n",
                        "    recognized_by: []\n"),
                change("duplicated action id", "  - id: R2\n", "  - id: R1\n"),
                change("required action renamed", "  - id: R2\n", "  - id: R2-renamed\n"),
                change("renamed user type", "recognition_order: [platform_admin, tenant_admin,",
                        "recognition_order: [platform_admin, tenant_administrator,"),
                change("misspelt platform_tenant", "    platform_tenant: read_only\n", "    platform_tenant: readonly\n"),
                change("platform_tenant removed", "    platform_tenant: read_only\n", ""),
                change("platform_tenant on the organization administrator", ORG_ADMIN_RECOGNITION,
                        ORG_ADMIN_RECOGNITION + "    platform_tenant: read_only\n"),
                change("platform administrator without security_trace", "    security_trace: true\n", ""),
                change("wildcard in a recognition pattern",
                        "function: System, action: Administration", "function: System, action: \"*\""),
                change("E9 without grants_outside_tenant", "    grants_outside_tenant: true\n", "\n"),
                change("E3 granting something else",
                        "    grants: { type: domain, domain: \"{tenant}\", function: Onboarding, action: Execute }\n",
                        "    grants: { type: domain, domain: \"{tenant}\", function: Other, action: Execute }\n"),
                change("E5 limited to Certification", "function: \"{tenant_admin_only_functions}\"", "function: Certification"),
                change("E10 limited to one function",
                        "    grants: { type: organization, domain: \"{tenant}\", function: \"*\", action: \"*\" }\n",
                        "    grants: { type: organization, domain: \"{tenant}\", function: Audit, action: \"*\" }\n"),
                change("Certification not reserved", "tenant_admin_only_functions: [Certification]",
                        "tenant_admin_only_functions: [Legal]"),
                change("blank reserved function", "tenant_admin_only_functions: [Certification]",
                        "tenant_admin_only_functions: [Certification, \"\"]"),
                change("read-only power without action", "read_only_powers: []",
                        "read_only_powers: [{ function: CustomerCare }]"),
                change("read_only on an action that writes", "    name: Revoke an attestation\n    writes: true\n",
                        "    name: Revoke an attestation\n    writes: true\n    read_only: true\n"),
                change("power_exempt without requires_power", "    name: Revoke an attestation\n",
                        "    name: Revoke an attestation\n    power_exempt: [user]\n"),
                change("power_exempt of an unknown type", "    power_exempt: [platform_admin]", "    power_exempt: [root]"),
                change("attestation_types without requires_power",
                        "    requires_power: { type: domain, domain: \"{tenant}\", function: Certification, action: Attest }\n", ""),
                change("E6 without attestation_types", "    attestation_types: [\"gx:LabelCredential\"]\n", ""),
                change("E6 with a blank attestation type", "[\"gx:LabelCredential\"]", "[\"\"]"),
                change("E6 requiring another power", "function: Certification, action: Attest",
                        "function: Certification, action: Read"),
                change("E6 exempting a user type", "    name: Issue a product certification\n",
                        "    name: Issue a product certification\n    power_exempt: [organization_admin]\n"),
                change("one more grant rule", "  - id: K2\n",
                        "  - id: E11\n    name: Grant Legal\n    writes: true\n    grants: { type: domain, "
                                + "domain: \"{tenant}\", function: Legal, action: Attest }\n    scope: { platform_admin: "
                                + "any_organization, tenant_admin: any_organization, organization_admin: any_organization, "
                                + "user: deny }\n  - id: K2\n"),
                change("one more rule granting outside the tenant", "    name: Revoke an attestation\n",
                        "    name: Revoke an attestation\n    grants_outside_tenant: true\n"),
                change("platform action without requires_power",
                        "    requires_power: { type: organization, domain: EUDISTACK, function: Audit, action: Write }\n",
                        ""),
                change("tenant action without requires_power",
                        "    requires_power: { type: domain, domain: \"{tenant}\", function: Audit, action: Read }\n", ""),
                change("plain user exempt from the power of an action open to it", "    power_exempt: [platform_admin]",
                        "    power_exempt: [platform_admin, user]"));
    }

    private static Arguments change(String name, String from, String to) {
        return Arguments.of(Named.of(name, from), to);
    }

    @Nested
    @DisplayName("Rules that protect a permission")
    class ProtectingRules {

        @ParameterizedTest
        @MethodSource("com.eudistack.authorization.pdp.matrix.MatrixValidatorTest#matricesThatWouldOpenAPermission")
        void validate_matrixThatWouldOpenAPermission_isRejected(String from, String to) {
            // Arrange
            String content = edit(platformMatrix(), from, to);

            // Act & Assert
            assertThatThrownBy(() -> snapshot(content)).isInstanceOf(InvalidMatrixException.class);
        }

        @ParameterizedTest
        @ValueSource(strings = {"E3", "E4", "E5", "E9", "E10"})
        void validate_grantRuleMissing_isRejected(String id) {
            // Arrange
            String content = edit(platformMatrix(), "  - id: " + id + "\n", "  - id: X" + id + "\n");

            // Act & Assert
            assertThatThrownBy(() -> snapshot(content))
                    .isInstanceOf(InvalidMatrixException.class)
                    .hasMessageContaining("Action " + id + " is required");
        }

        @Test
        void validate_productCertificationRuleMissing_isRejectedEvenIfTheServiceDoesNotDeclareIt() {
            // Arrange
            byte[] content = edit(platformMatrix(), "  - id: E6\n", "  - id: X6\n").getBytes(StandardCharsets.UTF_8);
            MatrixParser parser = new MatrixParser(List.of());

            // Act & Assert
            assertThatThrownBy(() -> parser.parse(content))
                    .isInstanceOf(InvalidMatrixException.class)
                    .hasMessageContaining("Action E6 is required");
        }
    }
}
