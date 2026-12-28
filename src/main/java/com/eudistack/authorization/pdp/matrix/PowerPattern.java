package com.eudistack.authorization.pdp.matrix;

import com.eudistack.authorization.pdp.Power;
import com.fasterxml.jackson.annotation.JsonProperty;

/**
 * One power as the matrix writes it. The domain may be {@value #TENANT_PLACEHOLDER}; in a grant rule the function
 * may be {@value #RESERVED_FUNCTIONS} or {@value #ANY}, and the action {@value #ANY}.
 */
public record PowerPattern(
        @JsonProperty("type") String type,
        @JsonProperty("domain") String domain,
        @JsonProperty("function") String function,
        @JsonProperty("action") String action
) {

    public static final String TENANT_PLACEHOLDER = "{tenant}";
    public static final String RESERVED_FUNCTIONS = "{tenant_admin_only_functions}";
    public static final String ANY = "*";

    public boolean isOfTenant() {
        return TENANT_PLACEHOLDER.equals(domain);
    }

    /** The domain this pattern names in a tenant of the given power domain; null if it needs one and has none. */
    public String resolvedDomain(String powerDomain) {
        return isOfTenant() ? powerDomain : domain;
    }

    /**
     * Whether a power held by the caller satisfies this pattern. Type, function and action are compared exactly;
     * the domain ignoring case.
     */
    public boolean isHeldBy(Power power, String powerDomain) {
        String expected = resolvedDomain(powerDomain);
        return power != null
                && type.equals(power.type())
                && function.equals(power.function())
                && expected != null && expected.equalsIgnoreCase(power.domain())
                && power.actions().contains(action);
    }

    /** The pattern as a power of a given domain, to name it in a decision. */
    public Power asPower(String powerDomain) {
        return Power.of(type, resolvedDomain(powerDomain), function, action);
    }
}
