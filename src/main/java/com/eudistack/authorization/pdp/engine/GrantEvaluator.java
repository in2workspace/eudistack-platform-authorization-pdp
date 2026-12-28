package com.eudistack.authorization.pdp.engine;

import com.eudistack.authorization.pdp.DenialReason;
import com.eudistack.authorization.pdp.Power;
import com.eudistack.authorization.pdp.matrix.AuthorizationMatrix;
import com.eudistack.authorization.pdp.matrix.AuthorizationMatrix.ActionRule;
import com.eudistack.authorization.pdp.matrix.PowerPattern;

import java.util.ArrayList;
import java.util.Collections;
import java.util.List;
import java.util.Objects;

/**
 * The grant rules a power falls under. Everything here ignores case, so a variant such as {@code legal} does not
 * slip past the reservation of {@code Legal}. When several rules match, the most specific one wins.
 */
final class GrantEvaluator {

    private static final String ORGANIZATION = "organization";
    private static final String DOMAIN = "domain";

    private GrantEvaluator() {
    }

    /**
     * One verdict per action of the power. A {@code domain} power of the tenant that no rule names yields none:
     * the base rule of issuance covers it.
     */
    static List<Verdict> evaluate(AuthorizationMatrix matrix, Recognition recognition, Power power) {
        boolean organization = ORGANIZATION.equalsIgnoreCase(power.type());
        if (!organization && !DOMAIN.equalsIgnoreCase(power.type())) {
            return List.of(Verdict.deny(null, DenialReason.UNSUPPORTED_POWER_TYPE, power));
        }
        boolean outsideTenant = power.domain() == null
                || !power.domain().equalsIgnoreCase(recognition.powerDomain())
                || matrix.isPlatformDomain(power.domain());
        // A power without actions is still judged, against the rules that take any action.
        List<String> actions = power.actions().isEmpty() ? Collections.singletonList(null) : power.actions();
        List<Verdict> verdicts = new ArrayList<>();
        for (String action : actions) {
            ActionRule rule = outsideTenant
                    ? matrix.actions().stream().filter(ActionRule::grantsOutsideTenant).findFirst().orElse(null)
                    : mostSpecific(matrix, power, action);
            if (rule != null) {
                verdicts.add(judge(matrix, recognition, rule, power));
            } else if (organization || outsideTenant) {
                verdicts.add(Verdict.deny(null, DenialReason.GRANT_NOT_ALLOWED, power));
            }
        }
        return verdicts;
    }

    private static Verdict judge(AuthorizationMatrix matrix, Recognition recognition, ActionRule rule, Power power) {
        Verdict verdict = ActionEvaluator.evaluate(matrix, recognition, rule.id());
        if (verdict.allowed()) {
            return Verdict.permit(rule.id(), verdict.scope(), power);
        }
        DenialReason reason = verdict.reason() == DenialReason.INSUFFICIENT_PERMISSION
                ? DenialReason.GRANT_NOT_ALLOWED
                : verdict.reason();
        return Verdict.deny(rule.id(), reason, power);
    }

    private static ActionRule mostSpecific(AuthorizationMatrix matrix, Power power, String action) {
        ActionRule best = null;
        int bestRank = -1;
        for (ActionRule rule : matrix.actions()) {
            int rank = rank(matrix, rule.grants(), power, action);
            if (rank > bestRank) {
                best = rule;
                bestRank = rank;
            }
        }
        return best;
    }

    /** How specifically the pattern names this power and action, or -1 when it does not match. */
    private static int rank(AuthorizationMatrix matrix, PowerPattern pattern, Power power, String action) {
        if (pattern == null || !pattern.type().equalsIgnoreCase(power.type()) || !pattern.isOfTenant()) {
            return -1;
        }
        int function;
        if (PowerPattern.ANY.equals(pattern.function())) {
            function = 0;
        } else if (PowerPattern.RESERVED_FUNCTIONS.equals(pattern.function())) {
            function = matrix.tenantAdminOnlyFunctions().stream()
                    .anyMatch(reserved -> reserved.equalsIgnoreCase(power.function())) ? 1 : -1;
        } else {
            function = pattern.function().equalsIgnoreCase(power.function()) ? 2 : -1;
        }
        boolean anyAction = PowerPattern.ANY.equals(pattern.action());
        if (function < 0 || !anyAction && !Objects.requireNonNullElse(action, "").equalsIgnoreCase(pattern.action())) {
            return -1;
        }
        return function * 2 + (anyAction ? 0 : 1);
    }
}
