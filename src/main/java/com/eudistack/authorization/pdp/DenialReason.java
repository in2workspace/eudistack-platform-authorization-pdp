package com.eudistack.authorization.pdp;

/** Why a decision denies. The service maps it, with the action, to its own error contract. */
public enum DenialReason {
    /** The tenant of the token is not the one of the request, or the request has none and the action needs it. */
    TENANT_MISMATCH,
    /** The tenant's power domain setting could not be read. */
    POWER_DOMAIN_UNAVAILABLE,
    /** The matrix has no rule for the action. */
    UNKNOWN_ACTION,
    /** An action that writes, from the platform tenant. */
    PLATFORM_TENANT_READ_ONLY,
    /** The caller lacks the power the action requires. */
    MISSING_REQUIRED_POWER,
    /** The caller's user type may not do the action. */
    INSUFFICIENT_PERMISSION,
    /** The resource belongs to an organization outside the caller's scope. */
    OUT_OF_SCOPE,
    /** The caller may not grant one of the powers. */
    GRANT_NOT_ALLOWED,
    /** A granted power is neither of type {@code organization} nor {@code domain}. */
    UNSUPPORTED_POWER_TYPE
}
