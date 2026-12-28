package com.eudistack.authorization.pdp;

import java.util.List;
import java.util.Objects;

/**
 * Who calls, as the service builds it from an already validated authentication.
 *
 * @param attestationId          identifier of the caller's attestation, kept in the decision for the audit record
 * @param organizationIdentifier organization the attestation represents
 * @param tenant                 tenant the access token was issued for
 * @param powers                 powers of the attestation
 */
public record Caller(String attestationId, String organizationIdentifier, String tenant, List<Power> powers) {

    public Caller {
        powers = powers == null ? List.of() : powers.stream().filter(Objects::nonNull).toList();
    }
}
