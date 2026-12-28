package com.eudistack.authorization.pdp;

import com.eudistack.authorization.pdp.engine.MatrixAuthorizationPdp;
import com.eudistack.authorization.pdp.matrix.MatrixParser;
import com.eudistack.authorization.pdp.matrix.MatrixSnapshot;

import java.io.IOException;
import java.io.UncheckedIOException;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.util.ArrayList;
import java.util.List;

import static org.assertj.core.api.Assertions.assertThat;

/** Matrices, callers and subjects shared by the tests. */
public final class Fixtures {

    public static final String TENANT = "acme";
    public static final String OWN_ORG = "VATES-SOUTH";
    public static final String OTHER_ORG = "VATES-NORTH";
    public static final List<String> ISSUER_ACTIONS =
            List.of("E1", "E2", "E6", "E7", "C1", "C2", "R1", "R2", "K2");

    private Fixtures() {
    }

    public static Path conformanceDir() {
        return Path.of(System.getProperty("conformance.dir"));
    }

    /** The product matrix, with LF line endings so the edits of the tests match. */
    public static String platformMatrix() {
        return read("platform.yaml");
    }

    /** The product matrix with CustomerCare and Legal reserved and CustomerCare · Read as read-only. */
    public static String domeMatrix() {
        return read("dome.yaml");
    }

    private static String read(String name) {
        try {
            return Files.readString(conformanceDir().resolve("matrices").resolve(name)).replace("\r\n", "\n");
        } catch (IOException e) {
            throw new UncheckedIOException(e);
        }
    }

    /** Replaces a fragment that must exist, so a test never passes against an unchanged matrix. */
    public static String edit(String matrix, String from, String to) {
        assertThat(matrix).contains(from);
        return matrix.replace(from, to);
    }

    public static MatrixSnapshot snapshot(String matrix) {
        return new MatrixParser(ISSUER_ACTIONS).parse(matrix.getBytes(StandardCharsets.UTF_8));
    }

    public static AuthorizationPdp pdp(String matrix) {
        MatrixSnapshot snapshot = snapshot(matrix);
        return new MatrixAuthorizationPdp(() -> snapshot);
    }

    public static Power platformAdminPower() {
        return Power.of("organization", "EUDISTACK", "System", "Administration");
    }

    public static Power tenantAdminPower(String domain) {
        return Power.of("organization", domain, "Onboarding", "Execute");
    }

    public static Power organizationAdminPower(String domain) {
        return Power.of("domain", domain, "Onboarding", "Execute");
    }

    public static Caller caller(String tenant, Power... powers) {
        return new Caller("attestation-1", OWN_ORG, tenant, List.of(powers));
    }

    public static Caller platformAdmin(String tenant) {
        return caller(tenant, platformAdminPower());
    }

    public static Caller tenantAdmin() {
        return caller(TENANT, tenantAdminPower(TENANT));
    }

    public static Caller organizationAdmin() {
        return caller(TENANT, organizationAdminPower(TENANT));
    }

    public static Caller user() {
        return caller(TENANT);
    }

    /** A subject calling the tenant its token was issued for, with no configured power domain. */
    public static Subject subject(Caller caller) {
        return new Subject(caller.tenant(), PowerDomain.notConfigured(), caller);
    }

    /** The same caller holding also the extra powers. */
    public static Caller with(Caller base, Power... extra) {
        List<Power> powers = new ArrayList<>(base.powers());
        powers.addAll(List.of(extra));
        return new Caller(base.attestationId(), base.organizationIdentifier(), base.tenant(), powers);
    }
}
