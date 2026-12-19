package dev.kiselfsecure.gateway.policy;

import dev.kiselfsecure.gateway.inspection.SensitiveDataScanner;
import dev.kiselfsecure.gateway.pipeline.CallContext;
import dev.kiselfsecure.gateway.pipeline.Decision;
import dev.kiselfsecure.gateway.pipeline.InspectionStage;
import dev.kiselfsecure.gateway.pipeline.StageId;
import java.util.Optional;
import org.springframework.stereotype.Component;

/**
 * S1: sensitive data in arguments first (ADR-003 Nr. 6/7, {@code rule_id: sensitive-data}), then the
 * agent's URL allowlist (ADR-003 Nr. 8, {@code rule_id: url-allowlist}), then the agent's rules, with
 * rules marked {@code blockAfterUntrusted} skipped after the agent read untrusted input (ADR-008).
 */
@Component
public class PolicyStage implements InspectionStage {

    public static final String SENSITIVE_RULE = "sensitive-data";

    private final PolicyEngine engine;
    private final SensitiveDataScanner scanner;
    private final UntrustedInputTracker untrusted;

    public PolicyStage(PolicyEngine engine, SensitiveDataScanner scanner, UntrustedInputTracker untrusted) {
        this.engine = engine;
        this.scanner = scanner;
        this.untrusted = untrusted;
    }

    @Override
    public StageId id() {
        return StageId.POLICY;
    }

    @Override
    public Decision onRequest(CallContext ctx) {
        Optional<String> sensitive = scanner.scan(ctx.arguments());
        if (sensitive.isPresent()) {
            return Decision.deny(StageId.POLICY, SENSITIVE_RULE, sensitive.get());
        }
        Optional<Decision> url = engine.checkUrls(ctx.agentId(), ctx.arguments());
        if (url.isPresent()) {
            return url.get();
        }
        boolean readUntrusted = untrusted.hasReadUntrusted(ctx.agentId(), ctx.receivedAt());
        return engine.evaluate(ctx.agentId(), ctx.upstream(), ctx.toolName(), ctx.arguments(), readUntrusted);
    }
}
