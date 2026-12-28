package com.eudistack.authorization.pdp.engine;

import com.eudistack.authorization.pdp.ActionRequest;
import com.eudistack.authorization.pdp.AuthorizationPdp;
import com.eudistack.authorization.pdp.Decision;
import com.eudistack.authorization.pdp.DenialReason;
import com.eudistack.authorization.pdp.IssuanceDecision;
import com.eudistack.authorization.pdp.IssuanceRequest;
import com.eudistack.authorization.pdp.PermittedAction;
import com.eudistack.authorization.pdp.Power;
import com.eudistack.authorization.pdp.PowerDomain;
import com.eudistack.authorization.pdp.Resource;
import com.eudistack.authorization.pdp.Scope;
import com.eudistack.authorization.pdp.Subject;
import com.eudistack.authorization.pdp.matrix.AuthorizationMatrix;
import com.eudistack.authorization.pdp.matrix.AuthorizationMatrix.ActionRule;
import com.eudistack.authorization.pdp.matrix.MatrixProvider;
import com.eudistack.authorization.pdp.matrix.MatrixSnapshot;

import java.util.ArrayList;
import java.util.LinkedHashSet;
import java.util.List;
import java.util.Objects;
import java.util.Set;

/** Decides with the platform action matrix. */
public final class MatrixAuthorizationPdp implements AuthorizationPdp {

    public static final String DEFAULT_PLATFORM_TENANT = "platform";

    private static final String ISSUE_OWN = "E1";
    private static final String ISSUE_ON_BEHALF = "E2";
    private static final String ISSUE_PRODUCT_CERTIFICATION = "E6";

    private final MatrixProvider matrixProvider;
    private final String platformTenant;

    public MatrixAuthorizationPdp(MatrixProvider matrixProvider) {
        this(matrixProvider, DEFAULT_PLATFORM_TENANT);
    }

    public MatrixAuthorizationPdp(MatrixProvider matrixProvider, String platformTenant) {
        this.matrixProvider = Objects.requireNonNull(matrixProvider, "matrixProvider");
        this.platformTenant = Objects.requireNonNull(platformTenant, "platformTenant");
    }

    @Override
    public Decision decide(ActionRequest request) {
        return decide(matrixProvider.current(), request);
    }

    @Override
    public IssuanceDecision decideIssuance(IssuanceRequest request) {
        MatrixSnapshot snapshot = matrixProvider.current();
        AuthorizationMatrix matrix = snapshot.matrix();
        Subject subject = request.subject();
        String organization = request.organizationIdentifier() == null || request.organizationIdentifier().isBlank()
                ? subject.caller().organizationIdentifier()
                : request.organizationIdentifier();
        Resource resource = new Resource(request.resourceId(), organization);
        String baseActionId = baseActionId(matrix, request.attestationType());

        DenialReason refused = contextDenial(matrix, subject, baseActionId);
        if (refused != null) {
            Decision decision = refusal(snapshot, subject, baseActionId, resource, refused);
            return new IssuanceDecision(decision, organization, List.of(baseActionId));
        }
        Recognition recognition = recognize(matrix, subject);

        Set<String> actionIds = new LinkedHashSet<>();
        List<Verdict> verdicts = new ArrayList<>();
        actionIds.add(baseActionId);
        if (!Objects.equals(organization, subject.caller().organizationIdentifier())) {
            actionIds.add(ISSUE_ON_BEHALF);
        }
        // Certifying needs no administrator, but handing out powers does.
        if (!request.powers().isEmpty()) {
            actionIds.add(ISSUE_OWN);
        }
        actionIds.forEach(actionId -> verdicts.add(issuanceVerdict(matrix, recognition, actionId)));
        for (Power power : request.powers()) {
            for (Verdict verdict : GrantEvaluator.evaluate(matrix, recognition, power)) {
                verdicts.add(verdict);
                if (verdict.actionId() != null) {
                    actionIds.add(verdict.actionId());
                }
            }
        }
        Verdict outcome = verdicts.stream()
                .filter(verdict -> !verdict.allowed())
                .findFirst()
                .orElse(verdicts.getFirst());
        Verdict named = outcome.actionId() != null
                ? outcome
                : Verdict.deny(baseActionId, outcome.reason(), outcome.evaluatedPower());
        return new IssuanceDecision(decision(snapshot, recognition, resource, named), organization,
                List.copyOf(actionIds));
    }

    @Override
    public List<PermittedAction> permittedActions(Subject subject) {
        MatrixSnapshot snapshot = matrixProvider.current();
        return snapshot.matrix().actions().stream()
                .map(rule -> decide(snapshot, new ActionRequest(subject, rule.id(), null)))
                .filter(Decision::allowed)
                .map(decision -> new PermittedAction(decision.actionId(), decision.scope()))
                .toList();
    }

    @Override
    public boolean canGrant(Subject subject, Power power) {
        Objects.requireNonNull(power, "power");
        MatrixSnapshot snapshot = matrixProvider.current();
        AuthorizationMatrix matrix = snapshot.matrix();
        if (contextDenial(matrix, subject, ISSUE_OWN) != null) {
            return false;
        }
        Recognition recognition = recognize(matrix, subject);
        return issuanceVerdict(matrix, recognition, ISSUE_OWN).allowed()
                && GrantEvaluator.evaluate(matrix, recognition, power).stream().allMatch(Verdict::allowed);
    }

    private Decision decide(MatrixSnapshot snapshot, ActionRequest request) {
        AuthorizationMatrix matrix = snapshot.matrix();
        Subject subject = request.subject();
        DenialReason refused = contextDenial(matrix, subject, request.actionId());
        if (refused != null) {
            return refusal(snapshot, subject, request.actionId(), request.resource(), refused);
        }
        Recognition recognition = recognize(matrix, subject);
        Verdict verdict = ActionEvaluator.evaluate(matrix, recognition, request.actionId());
        if (verdict.allowed() && isOutOfScope(verdict.scope(), request.resource(), subject)) {
            verdict = new Verdict(verdict.actionId(), DenialReason.OUT_OF_SCOPE, verdict.scope(),
                    verdict.evaluatedPower());
        }
        return decision(snapshot, recognition, request.resource(), verdict);
    }

    private static Verdict issuanceVerdict(AuthorizationMatrix matrix, Recognition recognition, String actionId) {
        Verdict verdict = ActionEvaluator.evaluate(matrix, recognition, actionId);
        // Issuing for another organization needs the whole tenant: there is no resource to narrow it by.
        if (ISSUE_ON_BEHALF.equals(actionId) && verdict.allowed() && verdict.scope() != Scope.ANY_ORGANIZATION) {
            return Verdict.deny(actionId, DenialReason.INSUFFICIENT_PERMISSION, verdict.evaluatedPower());
        }
        return verdict;
    }

    private static String baseActionId(AuthorizationMatrix matrix, String attestationType) {
        boolean productCertification = matrix.action(ISSUE_PRODUCT_CERTIFICATION)
                .map(rule -> attestationType != null && rule.attestationTypes().contains(attestationType))
                .orElse(false);
        return productCertification ? ISSUE_PRODUCT_CERTIFICATION : ISSUE_OWN;
    }

    /** Why the request is refused before looking at any power, or null. */
    private static DenialReason contextDenial(AuthorizationMatrix matrix, Subject subject, String actionId) {
        String tenant = subject.tenant();
        if (tenant == null || tenant.isBlank()) {
            return isTenantless(matrix, actionId) ? null : DenialReason.TENANT_MISMATCH;
        }
        if (!tenant.equalsIgnoreCase(subject.caller().tenant())) {
            return DenialReason.TENANT_MISMATCH;
        }
        return subject.powerDomain().state() == PowerDomain.State.UNAVAILABLE
                ? DenialReason.POWER_DOMAIN_UNAVAILABLE
                : null;
    }

    /** A platform action: it asks for a platform power and gives every user type the same plain allow. */
    private static boolean isTenantless(AuthorizationMatrix matrix, String actionId) {
        return matrix.action(actionId)
                .filter(rule -> rule.requiresPower() != null
                        && matrix.isPlatformDomain(rule.requiresPower().domain()))
                .map(ActionRule::scope)
                .map(scope -> scope.values().stream().allMatch(Scope.ALLOW::equals))
                .orElse(false);
    }

    private Recognition recognize(AuthorizationMatrix matrix, Subject subject) {
        String tenant = subject.tenant();
        if (tenant == null || tenant.isBlank()) {
            return Recognition.of(matrix, subject, null, false);
        }
        String powerDomain = Recognition.powerDomainOf(matrix, tenant, subject.powerDomain().value());
        return Recognition.of(matrix, subject, powerDomain, platformTenant.equalsIgnoreCase(tenant));
    }

    private static boolean isOutOfScope(Scope scope, Resource resource, Subject subject) {
        if (scope != Scope.OWN_ORGANIZATION || resource == null) {
            return false;
        }
        // Only a resource without id is a listing: one that exists and names no organization is not the caller's.
        if (resource.organizationIdentifier() == null) {
            return resource.id() != null;
        }
        return !resource.organizationIdentifier().equals(subject.caller().organizationIdentifier());
    }

    private static Decision refusal(MatrixSnapshot snapshot, Subject subject, String actionId, Resource resource,
                                    DenialReason reason) {
        return new Decision(false, reason, actionId, subject.caller(), subject.tenant(), null, null, null, null,
                resource, null, false, false, snapshot.sha256());
    }

    private static Decision decision(MatrixSnapshot snapshot, Recognition recognition, Resource resource,
                                     Verdict verdict) {
        return new Decision(verdict.allowed(), verdict.reason(), verdict.actionId(), recognition.caller(),
                recognition.subject().tenant(), recognition.powerDomain(), recognition.userType(),
                recognition.recognizedPower(), verdict.evaluatedPower(), resource, verdict.scope(),
                recognition.securityAction(), recognition.crossTenantView(), snapshot.sha256());
    }
}
