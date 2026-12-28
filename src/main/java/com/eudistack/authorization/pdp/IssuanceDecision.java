package com.eudistack.authorization.pdp;

import java.util.List;

/**
 * The decision on an issuance.
 *
 * @param decision               the first denial, or the permit of the base action ({@code E1} or {@code E6})
 * @param organizationIdentifier organization the attestation is issued for
 * @param actionIds              every action of the matrix the issuance needs
 */
public record IssuanceDecision(Decision decision, String organizationIdentifier, List<String> actionIds) {

    public IssuanceDecision {
        actionIds = List.copyOf(actionIds);
    }

    public boolean allowed() {
        return decision.allowed();
    }
}
