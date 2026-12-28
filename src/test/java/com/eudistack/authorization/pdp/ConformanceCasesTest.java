package com.eudistack.authorization.pdp;

import com.eudistack.authorization.pdp.engine.MatrixAuthorizationPdp;
import com.eudistack.authorization.pdp.matrix.MatrixParser;
import com.eudistack.authorization.pdp.matrix.MatrixSnapshot;
import com.fasterxml.jackson.databind.JsonNode;
import com.fasterxml.jackson.databind.ObjectMapper;
import com.fasterxml.jackson.dataformat.yaml.YAMLFactory;
import org.junit.jupiter.api.Named;
import org.junit.jupiter.params.ParameterizedTest;
import org.junit.jupiter.params.provider.Arguments;
import org.junit.jupiter.params.provider.MethodSource;

import java.io.IOException;
import java.nio.file.Files;
import java.nio.file.Path;
import java.util.ArrayList;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Locale;
import java.util.Map;
import java.util.stream.Stream;

import static org.assertj.core.api.Assertions.assertThat;

/** Runs the common cases the repository publishes for every engine. */
class ConformanceCasesTest {

    private static final ObjectMapper YAML = new ObjectMapper(new YAMLFactory());

    static Stream<Arguments> cases() throws IOException {
        List<Arguments> arguments = new ArrayList<>();
        try (Stream<Path> files = Files.list(Fixtures.conformanceDir().resolve("cases"))) {
            for (Path file : files.sorted().toList()) {
                JsonNode document = YAML.readTree(file.toFile());
                Path matrix = Fixtures.conformanceDir().resolve("matrices").resolve(document.path("matrix").asText());
                MatrixSnapshot snapshot = new MatrixParser(List.of()).parse(Files.readAllBytes(matrix));
                for (JsonNode testCase : document.path("cases")) {
                    String name = file.getFileName() + " · " + testCase.path("id").asText();
                    arguments.add(Arguments.of(Named.of(name, testCase), document.path("callers"), snapshot));
                }
            }
        }
        return arguments.stream();
    }

    @ParameterizedTest
    @MethodSource("cases")
    void decide_commonCase_givesTheExpectedDecision(JsonNode testCase, JsonNode callers, MatrixSnapshot snapshot) {
        // Arrange
        AuthorizationPdp pdp = new MatrixAuthorizationPdp(() -> snapshot);
        Subject subject = subject(testCase, callers.path(testCase.path("caller").asText()));
        Map<String, String> expected = new LinkedHashMap<>();
        testCase.path("expect").properties()
                .forEach(entry -> expected.put(entry.getKey(), entry.getValue().asText()));

        // Act
        Decision decision = decide(pdp, subject, testCase);

        // Assert
        Map<String, String> actual = new LinkedHashMap<>();
        expected.keySet().forEach(key -> actual.put(key, valueOf(decision, key)));
        assertThat(actual).isNotEmpty().isEqualTo(expected);
    }

    private static Decision decide(AuthorizationPdp pdp, Subject subject, JsonNode testCase) {
        String kind = testCase.path("kind").asText();
        if ("issuance".equals(kind)) {
            return pdp.decideIssuance(new IssuanceRequest(subject, text(testCase, "attestationType"),
                    text(testCase, "organization"), powers(testCase.path("powers")), null)).decision();
        }
        assertThat(kind).isEqualTo("action");
        String organization = text(testCase, "resourceOrganization");
        String resourceId = text(testCase, "resourceId");
        Resource resource = organization == null && resourceId == null ? null : new Resource(resourceId, organization);
        return pdp.decide(new ActionRequest(subject, testCase.path("action").asText(), resource));
    }

    private static Subject subject(JsonNode testCase, JsonNode caller) {
        assertThat(caller.isObject()).as("caller of the case is declared").isTrue();
        PowerDomain powerDomain = testCase.path("unavailable").asBoolean()
                ? PowerDomain.unavailable()
                : PowerDomain.of(text(testCase, "powerDomain"));
        return new Subject(text(testCase, "tenant"), powerDomain, new Caller("attestation-1",
                text(caller, "organization"), text(caller, "tenant"), powers(caller.path("powers"))));
    }

    private static List<Power> powers(JsonNode node) {
        List<Power> powers = new ArrayList<>();
        node.forEach(power -> {
            List<String> actions = new ArrayList<>();
            power.path("actions").forEach(action -> actions.add(action.asText()));
            powers.add(new Power(text(power, "type"), text(power, "domain"), text(power, "function"), actions));
        });
        return powers;
    }

    private static String text(JsonNode node, String field) {
        return node.hasNonNull(field) ? node.get(field).asText() : null;
    }

    private static String valueOf(Decision decision, String key) {
        return switch (key) {
            case "allowed" -> String.valueOf(decision.allowed());
            case "reason" -> decision.reason() == null ? null : decision.reason().name().toLowerCase(Locale.ROOT);
            case "userType" -> decision.userType();
            case "action" -> decision.actionId();
            case "scope" -> decision.scope() == null ? null : decision.scope().value();
            case "securityAction" -> String.valueOf(decision.securityAction());
            default -> throw new IllegalArgumentException("Unknown expectation: " + key);
        };
    }
}
