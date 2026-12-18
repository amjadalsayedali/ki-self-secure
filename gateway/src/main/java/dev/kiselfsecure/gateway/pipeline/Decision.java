package dev.kiselfsecure.gateway.pipeline;

import tools.jackson.databind.JsonNode;

/** Result of one stage (architektur.md §5.2). Reason codes: architektur.md §5.6. */
public record Decision(Verdict verdict, StageId stage, String ruleId, String reason, JsonNode redactedResult) {

    public static Decision allow(StageId stage) {
        return new Decision(Verdict.ALLOW, stage, null, null, null);
    }

    public static Decision allow(StageId stage, String ruleId) {
        return new Decision(Verdict.ALLOW, stage, ruleId, null, null);
    }

    public static Decision deny(StageId stage, String ruleId, String reason) {
        return new Decision(Verdict.DENY, stage, ruleId, reason, null);
    }

    public static Decision requireApproval(StageId stage, String ruleId, String reason) {
        return new Decision(Verdict.REQUIRE_APPROVAL, stage, ruleId, reason, null);
    }

    public boolean allowed() {
        return verdict == Verdict.ALLOW;
    }
}
