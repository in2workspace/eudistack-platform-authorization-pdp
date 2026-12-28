package com.eudistack.authorization.pdp;

/**
 * What the action is about. A null organization means there is none to check yet, as in a listing: the decision's
 * scope tells the service how to narrow the results.
 */
public record Resource(String id, String organizationIdentifier) {
}
