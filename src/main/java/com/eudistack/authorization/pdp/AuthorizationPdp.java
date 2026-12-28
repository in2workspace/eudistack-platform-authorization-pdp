package com.eudistack.authorization.pdp;

import java.util.List;

/**
 * The policy decision point. Every method is blocking but does no I/O, so it is safe on an event loop, and every
 * call works on a single snapshot of the matrix.
 */
public interface AuthorizationPdp {

    Decision decide(ActionRequest request);

    IssuanceDecision decideIssuance(IssuanceRequest request);

    /** The actions the caller can do, with their scope. Not a decision to record. */
    List<PermittedAction> permittedActions(Subject subject);

    /** Whether the caller can issue an attestation carrying this power. Not a decision to record. */
    boolean canGrant(Subject subject, Power power);
}
