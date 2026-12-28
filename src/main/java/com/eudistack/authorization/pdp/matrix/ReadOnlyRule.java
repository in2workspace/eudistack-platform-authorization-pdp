package com.eudistack.authorization.pdp.matrix;

import com.fasterxml.jackson.annotation.JsonProperty;

/**
 * The action is also open to the holders of a read-only power.
 *
 * @param onlyOrganization only the powers of type {@code organization} open it
 */
public record ReadOnlyRule(@JsonProperty("only_organization") boolean onlyOrganization) {
}
