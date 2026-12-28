package com.eudistack.authorization.pdp.engine;

import com.eudistack.authorization.pdp.DenialReason;
import com.eudistack.authorization.pdp.Power;
import com.eudistack.authorization.pdp.Scope;
import com.eudistack.authorization.pdp.matrix.AuthorizationMatrix;
import com.eudistack.authorization.pdp.matrix.AuthorizationMatrix.ActionRule;

/** Whether a recognized caller may do an action, leaving the resource aside. */
final class ActionEvaluator {

    private static final String ORGANIZATION = "organization";
    private static final String DOMAIN = "domain";

    private ActionEvaluator() {
    }

    static Verdict evaluate(AuthorizationMatrix matrix, Recognition recognition, String actionId) {
        ActionRule rule = matrix.action(actionId).orElse(null);
        if (rule == null) {
            return Verdict.deny(actionId, DenialReason.UNKNOWN_ACTION, recognition.recognizedPower());
        }
        if (rule.isWrite() && recognition.readOnlyCaller()) {
            return Verdict.deny(actionId, DenialReason.PLATFORM_TENANT_READ_ONLY, recognition.recognizedPower());
        }
        Power evaluated = recognition.recognizedPower();
        if (rule.requiresPower() != null && !rule.powerExempt().contains(recognition.userType())) {
            evaluated = recognition.caller().powers().stream()
                    .filter(power -> rule.requiresPower().isHeldBy(power, recognition.powerDomain()))
                    .findFirst()
                    .orElse(null);
            if (evaluated == null) {
                return Verdict.deny(actionId, DenialReason.MISSING_REQUIRED_POWER,
                        rule.requiresPower().asPower(recognition.powerDomain()));
            }
        }
        Scope scope = rule.scopeOf(recognition.userType());
        // A read-only power never opens an action that writes, whatever the matrix says.
        if (rule.readOnly() != null && !rule.isWrite()) {
            for (Power power : recognition.caller().powers()) {
                Scope readOnlyScope = readOnlyScope(matrix, rule, power, recognition.powerDomain());
                if (readOnlyScope.isWiderThan(scope)) {
                    scope = readOnlyScope;
                    evaluated = power;
                }
            }
        }
        return scope == Scope.DENY
                ? Verdict.deny(actionId, DenialReason.INSUFFICIENT_PERMISSION, evaluated)
                : Verdict.permit(actionId, scope, evaluated);
    }

    private static Scope readOnlyScope(AuthorizationMatrix matrix, ActionRule rule, Power power, String powerDomain) {
        boolean listed = powerDomain != null
                && powerDomain.equalsIgnoreCase(power.domain())
                && matrix.readOnlyPowers().stream().anyMatch(readOnly ->
                        readOnly.function().equals(power.function()) && power.actions().contains(readOnly.action()));
        if (!listed) {
            return Scope.DENY;
        }
        if (ORGANIZATION.equals(power.type())) {
            return Scope.ANY_ORGANIZATION;
        }
        return DOMAIN.equals(power.type()) && !rule.readOnly().onlyOrganization()
                ? Scope.OWN_ORGANIZATION
                : Scope.DENY;
    }
}
