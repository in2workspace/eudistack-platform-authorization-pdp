package com.eudistack.authorization.pdp.matrix;

import com.eudistack.authorization.pdp.Scope;
import com.fasterxml.jackson.annotation.JsonProperty;
import com.fasterxml.jackson.databind.annotation.JsonDeserialize;

import java.util.List;
import java.util.Map;
import java.util.Optional;

/**
 * The platform action matrix: the user types, how each is recognized by its powers, and what every action asks
 * for. Only a matrix that went through {@link MatrixParser} is safe to decide with.
 */
public record AuthorizationMatrix(
        @JsonProperty("version") int version,
        @JsonProperty("tenant_admin_only_functions") List<String> tenantAdminOnlyFunctions,
        @JsonProperty("read_only_powers") List<ReadOnlyPower> readOnlyPowers,
        @JsonProperty("user_types") Map<String, UserTypeRule> userTypes,
        @JsonProperty("recognition_order") List<String> recognitionOrder,
        @JsonProperty("actions") List<ActionRule> actions
) {

    public AuthorizationMatrix {
        tenantAdminOnlyFunctions = tenantAdminOnlyFunctions == null ? List.of() : List.copyOf(tenantAdminOnlyFunctions);
        readOnlyPowers = readOnlyPowers == null ? List.of() : List.copyOf(readOnlyPowers);
        userTypes = userTypes == null ? Map.of() : Map.copyOf(userTypes);
        recognitionOrder = recognitionOrder == null ? List.of() : List.copyOf(recognitionOrder);
        actions = actions == null ? List.of() : List.copyOf(actions);
    }

    public Optional<ActionRule> action(String actionId) {
        return actions.stream()
                .filter(action -> action.id().equals(actionId))
                .findFirst();
    }

    /**
     * Whether the domain is one of the literal domains user types are recognized by (the platform's
     * {@code EUDISTACK}), which is never a tenant's own.
     */
    public boolean isPlatformDomain(String domain) {
        return domain != null && userTypes.values().stream()
                .flatMap(rule -> rule.recognizedBy().stream())
                .filter(pattern -> !pattern.isOfTenant())
                .anyMatch(pattern -> pattern.domain().equalsIgnoreCase(domain));
    }

    /** A function and action whose holders may only read. */
    public record ReadOnlyPower(
            @JsonProperty("function") String function,
            @JsonProperty("action") String action
    ) {
    }

    public record UserTypeRule(
            @JsonProperty("name") String name,
            @JsonProperty("recognized_by") List<PowerPattern> recognizedBy,
            @JsonProperty("acts_as") String actsAs,
            @JsonProperty("platform_tenant") String platformTenant,
            @JsonProperty("security_trace") boolean securityTrace
    ) {
        public static final String READ_ONLY = "read_only";

        public UserTypeRule {
            recognizedBy = recognizedBy == null ? List.of() : List.copyOf(recognizedBy);
        }

        public boolean readOnlyInPlatformTenant() {
            return READ_ONLY.equals(platformTenant);
        }
    }

    /** {@code writes} is a {@link Boolean} so its absence fails validation instead of reading as "does not write". */
    public record ActionRule(
            @JsonProperty("id") String id,
            @JsonProperty("name") String name,
            @JsonProperty("writes") Boolean writes,
            @JsonProperty("grants") PowerPattern grants,
            @JsonProperty("grants_outside_tenant") boolean grantsOutsideTenant,
            @JsonProperty("requires_power") PowerPattern requiresPower,
            @JsonProperty("power_exempt") List<String> powerExempt,
            @JsonProperty("attestation_types") List<String> attestationTypes,
            @JsonProperty("read_only") @JsonDeserialize(using = ReadOnlyRuleDeserializer.class) ReadOnlyRule readOnly,
            @JsonProperty("scope") Map<String, Scope> scope
    ) {
        public ActionRule {
            powerExempt = powerExempt == null ? List.of() : List.copyOf(powerExempt);
            attestationTypes = attestationTypes == null ? List.of() : List.copyOf(attestationTypes);
            scope = scope == null ? Map.of() : Map.copyOf(scope);
        }

        public boolean isWrite() {
            return Boolean.TRUE.equals(writes);
        }

        public Scope scopeOf(String userType) {
            return scope.getOrDefault(userType, Scope.DENY);
        }
    }
}
