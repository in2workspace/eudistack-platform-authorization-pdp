package com.eudistack.authorization.pdp;

import java.util.Objects;

/**
 * The power domain configured for the request tenant. "Not configured" and "could not be read" are different
 * answers: the first falls back to the tenant name, the second denies.
 */
public record PowerDomain(State state, String value) {

    public enum State {
        CONFIGURED,
        NOT_CONFIGURED,
        UNAVAILABLE
    }

    public PowerDomain {
        Objects.requireNonNull(state, "state");
        if (state == State.CONFIGURED && (value == null || value.isBlank())) {
            throw new IllegalArgumentException("A configured power domain needs a value");
        }
    }

    /** A null or blank setting reads as "not configured". */
    public static PowerDomain of(String configured) {
        return configured == null || configured.isBlank()
                ? notConfigured()
                : new PowerDomain(State.CONFIGURED, configured);
    }

    public static PowerDomain notConfigured() {
        return new PowerDomain(State.NOT_CONFIGURED, null);
    }

    public static PowerDomain unavailable() {
        return new PowerDomain(State.UNAVAILABLE, null);
    }
}
