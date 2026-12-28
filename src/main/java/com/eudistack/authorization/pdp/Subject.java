package com.eudistack.authorization.pdp;

import java.util.Objects;

/**
 * Who calls and where.
 *
 * @param tenant      tenant of the request; null only for the platform actions that have no tenant
 * @param powerDomain power domain setting of that tenant; null reads as {@link PowerDomain#unavailable()}
 * @param caller      the authenticated caller
 */
public record Subject(String tenant, PowerDomain powerDomain, Caller caller) {

    public Subject {
        Objects.requireNonNull(caller, "caller");
        powerDomain = powerDomain == null ? PowerDomain.unavailable() : powerDomain;
    }
}
