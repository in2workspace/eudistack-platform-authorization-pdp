package com.eudistack.authorization.pdp;

/** An action the caller can do, and how far. */
public record PermittedAction(String actionId, Scope scope) {
}
