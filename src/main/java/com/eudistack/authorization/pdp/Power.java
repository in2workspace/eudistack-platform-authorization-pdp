package com.eudistack.authorization.pdp;

import java.util.List;
import java.util.Objects;

/**
 * One power of an attestation, as the caller holds it or as an issuance grants it. A part the attestation does
 * not carry is null, and no action reads as an empty list: such a power matches nothing that names that part.
 * Resolving field aliases is the caller's job.
 */
public record Power(String type, String domain, String function, List<String> actions) {

    public Power {
        actions = actions == null ? List.of() : actions.stream().filter(Objects::nonNull).toList();
    }

    public static Power of(String type, String domain, String function, String... actions) {
        return new Power(type, domain, function, List.of(actions));
    }
}
