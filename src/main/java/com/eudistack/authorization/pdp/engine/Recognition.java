package com.eudistack.authorization.pdp.engine;

import com.eudistack.authorization.pdp.Caller;
import com.eudistack.authorization.pdp.Power;
import com.eudistack.authorization.pdp.Subject;
import com.eudistack.authorization.pdp.UserTypes;
import com.eudistack.authorization.pdp.matrix.AuthorizationMatrix;
import com.eudistack.authorization.pdp.matrix.AuthorizationMatrix.UserTypeRule;
import org.slf4j.Logger;
import org.slf4j.LoggerFactory;

/** The caller as the matrix sees it in one request: its user type and what follows from it. */
record Recognition(
        Subject subject,
        String powerDomain,
        String userType,
        Power recognizedPower,
        boolean platformTenant,
        boolean securityTrace,
        boolean readOnlyCaller
) {

    private static final Logger LOG = LoggerFactory.getLogger(Recognition.class);

    Caller caller() {
        return subject.caller();
    }

    boolean securityAction() {
        return securityTrace && subject.tenant() != null && !platformTenant;
    }

    boolean crossTenantView() {
        return platformTenant && UserTypes.PLATFORM_ADMIN.equals(userType);
    }

    /**
     * The first user type of the recognition order whose power the caller holds.
     *
     * @param powerDomain null for a request without tenant, where only platform powers can match
     */
    static Recognition of(AuthorizationMatrix matrix, Subject subject, String powerDomain, boolean platformTenant) {
        for (String typeId : matrix.recognitionOrder()) {
            UserTypeRule rule = matrix.userTypes().get(typeId);
            Power recognizedPower = subject.caller().powers().stream()
                    .filter(power -> rule.recognizedBy().stream()
                            .anyMatch(pattern -> pattern.isHeldBy(power, powerDomain)))
                    .findFirst()
                    .orElse(null);
            if (recognizedPower != null || rule.recognizedBy().isEmpty()) {
                return new Recognition(subject, powerDomain, typeId, recognizedPower, platformTenant,
                        rule.securityTrace(), platformTenant && rule.readOnlyInPlatformTenant());
            }
        }
        // A validated matrix always ends in a catch-all type.
        throw new IllegalStateException("The authorization matrix recognizes no user type");
    }

    /**
     * The domain the tenant's powers carry: the configured one, or the tenant name. A platform domain is never a
     * tenant's: configured as one it is ignored, or every holder of the platform power would administer the tenant.
     */
    static String powerDomainOf(AuthorizationMatrix matrix, String tenant, String configured) {
        if (configured == null) {
            return tenant;
        }
        if (matrix.isPlatformDomain(configured)) {
            LOG.warn("Ignoring power domain '{}' of tenant '{}': it is a platform domain; using the tenant name",
                    configured, tenant);
            return tenant;
        }
        return configured;
    }
}
