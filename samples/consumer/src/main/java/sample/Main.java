package sample;

import com.eudistack.authorization.pdp.ActionRequest;
import com.eudistack.authorization.pdp.Caller;
import com.eudistack.authorization.pdp.Decision;
import com.eudistack.authorization.pdp.Power;
import com.eudistack.authorization.pdp.PowerDomain;
import com.eudistack.authorization.pdp.Subject;
import com.eudistack.authorization.pdp.engine.MatrixAuthorizationPdp;
import com.eudistack.authorization.pdp.matrix.FileMatrixProvider;
import com.eudistack.authorization.pdp.matrix.MatrixLoadListener;
import org.slf4j.Logger;
import org.slf4j.LoggerFactory;

import java.nio.file.Path;
import java.util.List;

/** Loads a matrix and takes one decision; fails if it is not the expected one. */
public final class Main {

    private static final Logger LOG = LoggerFactory.getLogger(Main.class);

    private Main() {
    }

    public static void main(String[] args) {
        Path matrix = Path.of(args.length > 0 ? args[0] : "../../conformance/matrices/platform.yaml");
        Caller caller = new Caller("attestation-1", "VATES-A00000000", "acme",
                List.of(Power.of("organization", "acme", "Onboarding", "Execute")));
        try (var provider = new FileMatrixProvider(matrix, List.of("C1"), MatrixLoadListener.NONE)) {
            Decision decision = new MatrixAuthorizationPdp(provider).decide(new ActionRequest(
                    new Subject("acme", PowerDomain.notConfigured(), caller), "C1", null));
            LOG.info("allowed={} userType={} scope={}", decision.allowed(), decision.userType(), decision.scope());
            if (!decision.allowed()) {
                throw new IllegalStateException("The tenant administrator was denied: " + decision.reason());
            }
        }
    }
}
