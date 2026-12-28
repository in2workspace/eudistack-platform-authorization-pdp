package com.eudistack.authorization.pdp;

import java.util.List;
import java.util.Objects;

/**
 * A request to issue an attestation.
 *
 * @param subject                who issues and where
 * @param attestationType        type identifier of the attestation
 * @param organizationIdentifier organization to issue for; null or blank means the caller's
 * @param powers                 powers the attestation carries
 * @param resourceId             identifier of the issuance process, if there is one
 */
public record IssuanceRequest(Subject subject, String attestationType, String organizationIdentifier,
                              List<Power> powers, String resourceId) {

    public IssuanceRequest {
        Objects.requireNonNull(subject, "subject");
        // A null power is kept as an empty one, so it is judged (and denied) instead of skipped.
        powers = powers == null ? List.of() : powers.stream()
                .map(power -> power == null ? new Power(null, null, null, null) : power)
                .toList();
    }
}
