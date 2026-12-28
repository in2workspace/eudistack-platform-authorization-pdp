package com.eudistack.authorization.pdp.matrix;

import com.eudistack.authorization.pdp.Scope;
import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.Nested;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.params.ParameterizedTest;
import org.junit.jupiter.params.provider.CsvSource;

import java.nio.charset.StandardCharsets;
import java.util.List;

import static com.eudistack.authorization.pdp.Fixtures.domeMatrix;
import static com.eudistack.authorization.pdp.Fixtures.edit;
import static com.eudistack.authorization.pdp.Fixtures.platformMatrix;
import static com.eudistack.authorization.pdp.Fixtures.snapshot;
import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.assertThatThrownBy;

class MatrixParserTest {

    private static final String K1_READ_ONLY = "    read_only: { only_organization: true }\n";

    @Nested
    @DisplayName("Reading the platform matrix")
    class Reading {

        @Test
        void parse_productMatrix_readsTheNewFields() {
            // Arrange
            String content = platformMatrix();

            // Act
            MatrixSnapshot result = snapshot(content);

            // Assert
            AuthorizationMatrix matrix = result.matrix();
            assertThat(matrix.tenantAdminOnlyFunctions()).containsExactly("Certification");
            assertThat(matrix.readOnlyPowers()).isEmpty();
            assertThat(matrix.action("E6").orElseThrow().attestationTypes()).containsExactly("gx:LabelCredential");
            assertThat(matrix.action("A2").orElseThrow().powerExempt()).containsExactly("platform_admin");
            assertThat(matrix.action("C1").orElseThrow().readOnly()).isEqualTo(new ReadOnlyRule(false));
            assertThat(matrix.action("K1").orElseThrow().readOnly()).isEqualTo(new ReadOnlyRule(true));
            assertThat(matrix.action("E4").orElseThrow().scopeOf("tenant_admin")).isEqualTo(Scope.DENY);
            assertThat(result.sha256()).matches("[0-9a-f]{64}");
        }

        @Test
        void parse_environmentLists_readsReservedFunctionsAndReadOnlyPowers() {
            // Arrange
            String content = domeMatrix();

            // Act
            AuthorizationMatrix matrix = snapshot(content).matrix();

            // Assert
            assertThat(matrix.tenantAdminOnlyFunctions()).containsExactly("Certification", "CustomerCare", "Legal");
            assertThat(matrix.readOnlyPowers())
                    .containsExactly(new AuthorizationMatrix.ReadOnlyPower("CustomerCare", "Read"));
        }

        @Test
        void parse_readOnlyFalse_leavesTheActionClosedToReadOnlyPowers() {
            // Arrange
            String content = edit(platformMatrix(), K1_READ_ONLY, "    read_only: false\n");

            // Act
            AuthorizationMatrix matrix = snapshot(content).matrix();

            // Assert
            assertThat(matrix.action("K1").orElseThrow().readOnly()).isNull();
        }
    }

    @Nested
    @DisplayName("Strictness")
    class Strictness {

        @ParameterizedTest
        @CsvSource(delimiterString = "->", value = {
                "version: 1 -> versoin: 1",
                "read_only_powers: [] -> readonly_powers: []",
                "    security_trace: true -> '    security_trace: true\n    security_traces: true'",
                "version: 1 -> 'version: 1\nversion: 1'",
                "read_only: { only_organization: true } -> read_only: { only_organisation: true }",
                "read_only: { only_organization: true } -> read_only: yes please",
                "organization_admin: own_organization, user: deny -> organization_admin: own, user: deny",
                "recognition_order: [platform_admin, -> recognition_order: [null, platform_admin,"
        })
        void parse_unknownDuplicatedOrMalformedContent_isRejected(String from, String to) {
            // Arrange
            String content = edit(platformMatrix(), from, to);

            // Act & Assert
            assertThatThrownBy(() -> snapshot(content)).isInstanceOf(InvalidMatrixException.class);
        }

        @ParameterizedTest
        @CsvSource({"''", "'   '", "'- a list'", "'version: 1'"})
        void parse_contentThatIsNotAMatrix_isRejected(String content) {
            // Arrange
            MatrixParser parser = new MatrixParser(List.of());

            // Act & Assert
            assertThatThrownBy(() -> parser.parse(content.getBytes(StandardCharsets.UTF_8)))
                    .isInstanceOf(InvalidMatrixException.class);
        }

        @ParameterizedTest
        @CsvSource(delimiterString = "->", value = {
                "version: 1 -> versoin: 1",
                "recognition_order: [platform_admin, -> recognition_order: [[platform_admin,"
        })
        void parse_rejectedMatrix_saysWhereWithoutQuotingTheFile(String from, String to) {
            // Arrange
            byte[] content = edit(platformMatrix(), from, to).getBytes(StandardCharsets.UTF_8);
            MatrixParser parser = new MatrixParser(List.of());

            // Act & Assert
            assertThatThrownBy(() -> parser.parse(content))
                    .isInstanceOf(InvalidMatrixException.class)
                    .hasMessageContaining("line ")
                    .satisfies(e -> assertThat(e.getMessage())
                            .doesNotContain("Platform action matrix")
                            .hasSizeLessThan(1000));
        }

        @Test
        void parse_requiredActionMissing_isRejected() {
            // Arrange
            MatrixParser parser = new MatrixParser(List.of("Z9"));
            byte[] content = platformMatrix().getBytes(StandardCharsets.UTF_8);

            // Act & Assert
            assertThatThrownBy(() -> parser.parse(content))
                    .isInstanceOf(InvalidMatrixException.class)
                    .hasMessageContaining("Z9");
        }
    }
}
