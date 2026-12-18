package dev.kiselfsecure.gateway.pipeline;

import java.util.ArrayList;
import java.util.Comparator;
import java.util.List;
import org.slf4j.Logger;
import org.slf4j.LoggerFactory;
import org.springframework.stereotype.Component;
import tools.jackson.databind.JsonNode;

/**
 * Runs every stage and combines the verdicts (architektur.md §4.3): all stages always run so the
 * audit entry carries every reason; the strictest verdict wins, ties go to the earlier stage.
 * A stage that throws yields {@code DENY STAGE_ERROR} (fail-closed).
 */
@Component
public class InspectionPipeline {

    private static final Logger log = LoggerFactory.getLogger(InspectionPipeline.class);

    private final List<InspectionStage> stages;

    public InspectionPipeline(List<InspectionStage> stages) {
        this.stages = stages.stream().sorted(Comparator.comparing(InspectionStage::id)).toList();
    }

    public record Outcome(Decision decision, List<Decision> all) {}

    public Outcome onRequest(CallContext ctx) {
        List<Decision> all = new ArrayList<>();
        for (InspectionStage stage : stages) {
            Decision d;
            try {
                d = stage.onRequest(ctx);
                if (d == null || d.verdict() == Verdict.REDACT) {
                    // Requests are never modified (architektur.md §4.3, W5).
                    d = Decision.deny(stage.id(), null, "STAGE_ERROR");
                }
            } catch (RuntimeException e) {
                log.warn("Stage {} failed for request {}: {}", stage.id(), ctx.requestId(), e.toString());
                d = Decision.deny(stage.id(), null, "STAGE_ERROR");
            }
            all.add(d);
        }
        return new Outcome(strictest(all), List.copyOf(all));
    }

    public Outcome onResponse(CallContext ctx, JsonNode result) {
        List<Decision> all = new ArrayList<>();
        JsonNode current = result;
        for (InspectionStage stage : stages) {
            Decision d;
            try {
                d = stage.onResponse(ctx, current);
                if (d == null || (d.verdict() == Verdict.REDACT && d.redactedResult() == null)) {
                    d = Decision.deny(stage.id(), null, "STAGE_ERROR");
                }
            } catch (RuntimeException e) {
                log.warn("Stage {} failed for response {}: {}", stage.id(), ctx.requestId(), e.toString());
                d = Decision.deny(stage.id(), null, "STAGE_ERROR");
            }
            if (d.verdict() == Verdict.REDACT) {
                current = d.redactedResult();
            }
            all.add(d);
        }
        Decision strictest = strictest(all);
        if (strictest.verdict() == Verdict.REDACT) {
            strictest = new Decision(Verdict.REDACT, strictest.stage(), strictest.ruleId(), strictest.reason(), current);
        }
        return new Outcome(strictest, List.copyOf(all));
    }

    /**
     * Strictest verdict wins. Among equally strict decisions a specific reason beats the generic
     * default deny ({@code NO_MATCHING_RULE}), otherwise the earlier stage wins. If the chosen
     * decision names no rule, the rule of an equally strict POLICY decision is kept, so audit and
     * error message still say which rule applied (ATK-009, ATK-011).
     */
    static Decision strictest(List<Decision> decisions) {
        Decision best = null;
        for (Decision d : decisions) {
            if (best == null || d.verdict().compareTo(best.verdict()) > 0
                    || (d.verdict() == best.verdict() && isGenericDeny(best) && !isGenericDeny(d))) {
                best = d;
            }
        }
        if (best == null) {
            return Decision.allow(StageId.PIPELINE);
        }
        if (best.ruleId() == null) {
            for (Decision d : decisions) {
                if (d.stage() == StageId.POLICY && d.verdict() == best.verdict() && d.ruleId() != null) {
                    return new Decision(best.verdict(), best.stage(), d.ruleId(), best.reason(), best.redactedResult());
                }
            }
        }
        return best;
    }

    private static boolean isGenericDeny(Decision d) {
        return "NO_MATCHING_RULE".equals(d.reason());
    }
}
