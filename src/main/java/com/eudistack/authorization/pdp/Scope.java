package com.eudistack.authorization.pdp;

import com.fasterxml.jackson.annotation.JsonCreator;
import com.fasterxml.jackson.annotation.JsonValue;

/** How far a user type reaches on an action, as the matrix writes it. */
public enum Scope {
    ANY_ORGANIZATION("any_organization", 2),
    OWN_ORGANIZATION("own_organization", 1),
    DENY("deny", 0),
    ALLOW("allow", 2);

    private final String value;
    private final int width;

    Scope(String value, int width) {
        this.value = value;
        this.width = width;
    }

    @JsonValue
    public String value() {
        return value;
    }

    public boolean isWiderThan(Scope other) {
        return width > other.width;
    }

    @JsonCreator
    public static Scope fromValue(String value) {
        for (Scope scope : values()) {
            if (scope.value.equals(value)) {
                return scope;
            }
        }
        throw new IllegalArgumentException("Unknown scope: " + value);
    }
}
