package com.eudistack.authorization.pdp;

import java.util.Objects;

/** A request to do one action of the matrix, on a resource or on none. */
public record ActionRequest(Subject subject, String actionId, Resource resource) {

    public ActionRequest {
        Objects.requireNonNull(subject, "subject");
        Objects.requireNonNull(actionId, "actionId");
    }
}
