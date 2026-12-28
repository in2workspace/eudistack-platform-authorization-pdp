package com.eudistack.authorization.pdp;

/**
 * What the action is about. A resource with neither id nor organization stands for a listing: there is none to check
 * yet, and the decision's scope tells the service how to narrow the results. One with an id and no organization is
 * outside every {@code own_organization} scope.
 */
public record Resource(String id, String organizationIdentifier) {
}
