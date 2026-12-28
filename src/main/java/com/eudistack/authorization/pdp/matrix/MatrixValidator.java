package com.eudistack.authorization.pdp.matrix;

import com.eudistack.authorization.pdp.Scope;
import com.eudistack.authorization.pdp.UserTypes;
import com.eudistack.authorization.pdp.matrix.AuthorizationMatrix.ActionRule;
import com.eudistack.authorization.pdp.matrix.AuthorizationMatrix.UserTypeRule;

import java.util.Collection;
import java.util.HashSet;
import java.util.List;
import java.util.Map;
import java.util.Objects;
import java.util.Set;
import java.util.stream.Stream;

/**
 * Rejects every omission or misspelling that would read as "allowed": the matrix is a security policy. The grant
 * rules {@code E3}, {@code E4}, {@code E5}, {@code E9} and {@code E10} must be exactly the platform's, and no other
 * action may grant, because an environment only changes the reserved functions and the read-only powers.
 */
final class MatrixValidator {

    private static final String RESERVED_FUNCTION = "Certification";
    private static final String OUTSIDE_TENANT_RULE = "E9";
    private static final String PRODUCT_CERTIFICATION_RULE = "E6";
    private static final String ORGANIZATION = "organization";
    private static final String DOMAIN = "domain";
    private static final Map<String, PowerPattern> GRANT_RULES = Map.of(
            "E3", new PowerPattern(DOMAIN, PowerPattern.TENANT_PLACEHOLDER, "Onboarding", "Execute"),
            "E4", new PowerPattern(ORGANIZATION, PowerPattern.TENANT_PLACEHOLDER, "Onboarding", "Execute"),
            "E5", new PowerPattern(DOMAIN, PowerPattern.TENANT_PLACEHOLDER, PowerPattern.RESERVED_FUNCTIONS,
                    PowerPattern.ANY),
            "E10", new PowerPattern(ORGANIZATION, PowerPattern.TENANT_PLACEHOLDER, PowerPattern.ANY, PowerPattern.ANY));
    private static final PowerPattern CERTIFICATION_POWER =
            new PowerPattern(DOMAIN, PowerPattern.TENANT_PLACEHOLDER, RESERVED_FUNCTION, "Attest");

    private MatrixValidator() {
    }

    static void validate(AuthorizationMatrix matrix, Collection<String> requiredActionIds) {
        require(!matrix.userTypes().isEmpty() && !matrix.recognitionOrder().isEmpty() && !matrix.actions().isEmpty(),
                "The matrix must define user_types, recognition_order and actions");
        validateUserTypes(matrix);
        Set<String> ids = new HashSet<>();
        for (ActionRule action : matrix.actions()) {
            validateAction(action, matrix.recognitionOrder());
            require(ids.add(action.id()), "Duplicated action id: " + action.id());
        }
        for (String required : requiredActionIds) {
            require(ids.contains(required), "The matrix has no rule for action " + required);
        }
        validateGrantRules(matrix);
        validateProductCertification(matrix);
        validateReservedFunctions(matrix);
        validateReadOnly(matrix);
    }

    private static void validateUserTypes(AuthorizationMatrix matrix) {
        List<String> order = matrix.recognitionOrder();
        // A renamed type would silently demote its holders to "user".
        for (String known : List.of(UserTypes.PLATFORM_ADMIN, UserTypes.TENANT_ADMIN,
                UserTypes.ORGANIZATION_ADMIN, UserTypes.USER)) {
            require(order.contains(known), "recognition_order must include the user type " + known);
        }
        for (int i = 0; i < order.size(); i++) {
            String type = order.get(i);
            UserTypeRule rule = matrix.userTypes().get(type);
            require(rule != null, "recognition_order references an unknown user type: " + type);
            boolean last = i == order.size() - 1;
            require(last == rule.recognizedBy().isEmpty(),
                    "Only the last user type of recognition_order, and it must, is recognized by no power: " + type);
            rule.recognizedBy().forEach(pattern -> validateExactPattern(pattern, "recognized_by of " + type));
            require(rule.platformTenant() == null || rule.readOnlyInPlatformTenant(),
                    "platform_tenant of " + type + " must be " + UserTypeRule.READ_ONLY + " or absent");
            boolean platformPower = rule.recognizedBy().stream().anyMatch(pattern -> !pattern.isOfTenant());
            // From the platform tenant a read-only caller sees every tenant: only a platform power may open that.
            require(platformPower == rule.readOnlyInPlatformTenant(),
                    "platform_tenant is required for a user type recognized by a platform power, and only for it: "
                            + type);
            require(!platformPower || rule.securityTrace(),
                    "security_trace is required for a user type recognized by a platform power: " + type);
        }
    }

    private static void validateAction(ActionRule action, List<String> userTypes) {
        require(action.id() != null && action.writes() != null, "Every action needs an id and writes");
        for (String type : userTypes) {
            require(action.scope().containsKey(type), "Action " + action.id() + " has no scope for user type " + type);
        }
        if (action.requiresPower() != null) {
            validateExactPattern(action.requiresPower(), "requires_power of " + action.id());
        }
        // A plain user holds no administration power: the required one is all that protects what is open to it.
        require(action.scopeOf(UserTypes.USER) == Scope.DENY
                        || action.requiresPower() != null && !action.powerExempt().contains(UserTypes.USER),
                "Action " + action.id() + " is open to the user type " + UserTypes.USER + " and must require a power");
        require(action.powerExempt().isEmpty() || action.requiresPower() != null,
                "Action " + action.id() + " lists power_exempt and must state requires_power");
        require(userTypes.containsAll(action.powerExempt()),
                "Action " + action.id() + " exempts an unknown user type");
        require(action.attestationTypes().isEmpty() || action.requiresPower() != null,
                "Action " + action.id() + " lists attestation_types and must state requires_power");
    }

    private static void validateGrantRules(AuthorizationMatrix matrix) {
        GRANT_RULES.forEach((id, pattern) -> require(
                matrix.action(id).map(ActionRule::grants).filter(pattern::equals).isPresent(),
                "Action " + id + " is required and must grant " + pattern));
        require(matrix.action(OUTSIDE_TENANT_RULE).map(ActionRule::grantsOutsideTenant).orElse(false),
                "Action " + OUTSIDE_TENANT_RULE + " is required and must state grants_outside_tenant");
        // The most specific rule wins, so one more grant rule could take a power away from the ones above.
        matrix.actions().forEach(action -> {
            require(action.grants() == null || GRANT_RULES.containsKey(action.id()),
                    "Action " + action.id() + " cannot state grants");
            require(!action.grantsOutsideTenant() || OUTSIDE_TENANT_RULE.equals(action.id()),
                    "Action " + action.id() + " cannot state grants_outside_tenant");
        });
        // Every power that makes somebody an administrator of the tenant has a rule saying who grants it.
        matrix.userTypes().values().stream()
                .flatMap(rule -> rule.recognizedBy().stream())
                .filter(PowerPattern::isOfTenant)
                .forEach(pattern -> require(
                        matrix.actions().stream().anyMatch(action -> pattern.equals(action.grants())),
                        "No rule says who grants " + pattern));
    }

    /** Without its types or its power, a product certification would be issued as any other attestation. */
    private static void validateProductCertification(AuthorizationMatrix matrix) {
        require(matrix.action(PRODUCT_CERTIFICATION_RULE)
                        .filter(rule -> CERTIFICATION_POWER.equals(rule.requiresPower()))
                        .filter(rule -> rule.powerExempt().isEmpty())
                        .filter(rule -> !rule.attestationTypes().isEmpty()
                                && rule.attestationTypes().stream().allMatch(MatrixValidator::isText))
                        .isPresent(),
                "Action " + PRODUCT_CERTIFICATION_RULE + " is required, with attestation_types, no power_exempt and "
                        + "requires_power " + CERTIFICATION_POWER);
    }

    private static void validateReservedFunctions(AuthorizationMatrix matrix) {
        require(matrix.tenantAdminOnlyFunctions().stream().allMatch(MatrixValidator::isText),
                "tenant_admin_only_functions must not have blank entries");
        require(matrix.tenantAdminOnlyFunctions().stream().anyMatch(RESERVED_FUNCTION::equalsIgnoreCase),
                RESERVED_FUNCTION + " must be in tenant_admin_only_functions");
    }

    private static void validateReadOnly(AuthorizationMatrix matrix) {
        require(matrix.readOnlyPowers().stream().allMatch(power -> isText(power.function()) && isText(power.action())),
                "Every read_only_powers entry needs a function and an action");
        matrix.actions().stream()
                .filter(action -> action.readOnly() != null)
                .forEach(action -> require(!action.isWrite(),
                        "Action " + action.id() + " writes and cannot be read_only"));
    }

    /** A pattern a held power is compared with: no wildcard, which would never match. */
    private static void validateExactPattern(PowerPattern pattern, String where) {
        require(isComplete(pattern), "Incomplete power pattern in " + where);
        require(Stream.of(pattern.function(), pattern.action())
                        .noneMatch(part -> PowerPattern.ANY.equals(part)
                                || PowerPattern.RESERVED_FUNCTIONS.equals(part)),
                "Wildcards are only allowed in grants, found one in " + where);
    }

    private static boolean isComplete(PowerPattern pattern) {
        return Stream.of(pattern.type(), pattern.domain(), pattern.function(), pattern.action())
                .allMatch(part -> Objects.nonNull(part) && !part.isBlank());
    }

    private static boolean isText(String value) {
        return value != null && !value.isBlank();
    }

    private static void require(boolean condition, String message) {
        if (!condition) {
            throw new InvalidMatrixException(message);
        }
    }
}
