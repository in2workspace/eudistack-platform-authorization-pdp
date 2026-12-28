package com.eudistack.authorization.pdp;

/**
 * The outcome of one decision. It is a value: the library records nothing and throws nothing on a denial.
 *
 * @param allowed         whether the action may go ahead
 * @param reason          why not; null when allowed
 * @param actionId        action of the matrix that decided; on a denied issuance, the one that denied it
 * @param caller          who asked
 * @param tenant          tenant of the request
 * @param powerDomain     power domain the caller's powers were compared with; null if it was never resolved
 * @param userType        user type recognized; null when denied before looking at the powers
 * @param recognizedPower power that gave the caller its user type, if any
 * @param evaluatedPower  power that allowed the action, the one that was missing, or the granted one that was refused
 * @param resource        resource of the request, if any
 * @param scope           scope of the caller on the action; null when it has none
 * @param securityAction  the platform administrator acting inside a tenant
 * @param crossTenantView the platform administrator reading from the platform tenant, which sees every tenant
 * @param matrixSha256    fingerprint of the matrix that decided
 */
public record Decision(
        boolean allowed,
        DenialReason reason,
        String actionId,
        Caller caller,
        String tenant,
        String powerDomain,
        String userType,
        Power recognizedPower,
        Power evaluatedPower,
        Resource resource,
        Scope scope,
        boolean securityAction,
        boolean crossTenantView,
        String matrixSha256
) {
}
