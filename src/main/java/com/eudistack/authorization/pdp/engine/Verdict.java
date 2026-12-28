package com.eudistack.authorization.pdp.engine;

import com.eudistack.authorization.pdp.DenialReason;
import com.eudistack.authorization.pdp.Power;
import com.eudistack.authorization.pdp.Scope;

/** What one rule says, before it is dressed as a decision. */
record Verdict(String actionId, DenialReason reason, Scope scope, Power evaluatedPower) {

    static Verdict permit(String actionId, Scope scope, Power evaluatedPower) {
        return new Verdict(actionId, null, scope, evaluatedPower);
    }

    static Verdict deny(String actionId, DenialReason reason, Power evaluatedPower) {
        return new Verdict(actionId, reason, null, evaluatedPower);
    }

    boolean allowed() {
        return reason == null;
    }
}
