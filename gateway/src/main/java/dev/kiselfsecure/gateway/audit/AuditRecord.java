package dev.kiselfsecure.gateway.audit;

import dev.kiselfsecure.gateway.pipeline.Decision;
import java.util.List;
import tools.jackson.databind.JsonNode;
import tools.jackson.databind.node.ObjectNode;

/**
 * What the gateway wants to log; {@link AuditLog} adds seq, ts and the hashes (ADR-004).
 * Argument values are never stored, only names, types, lengths and a digest (ATK-002, ATK-003).
 */
public record AuditRecord(Kind kind, String requestId, String agentId, String upstream, String method,
                          String toolName, String verdict, String stage, String ruleId, String reason,
                          List<Decision> reasons, ObjectNode argsSummary, String argsSha256,
                          String traceId, ObjectNode detail) {

    public enum Kind { DECISION, RESULT, CONFIG_LOADED, PROTOCOL, CHECKPOINT }

    public static Builder of(Kind kind) {
        return new Builder(kind);
    }

    /** Small builder, because most entries set only a few fields. */
    public static final class Builder {
        private final Kind kind;
        private String requestId, agentId, upstream, method, toolName, verdict, stage, ruleId, reason, argsSha256, traceId;
        private List<Decision> reasons = List.of();
        private ObjectNode argsSummary, detail;

        private Builder(Kind kind) {
            this.kind = kind;
        }

        public Builder request(String requestId, String traceId) { this.requestId = requestId; this.traceId = traceId; return this; }
        public Builder agent(String agentId) { this.agentId = agentId; return this; }
        public Builder target(String upstream, String method, String toolName) {
            this.upstream = upstream; this.method = method; this.toolName = toolName; return this;
        }
        public Builder decision(Decision d) {
            this.verdict = d.verdict().name();
            this.stage = d.stage() != null ? d.stage().name() : null;
            this.ruleId = d.ruleId();
            this.reason = d.reason();
            return this;
        }
        public Builder verdict(String verdict, String stage, String ruleId, String reason) {
            this.verdict = verdict; this.stage = stage; this.ruleId = ruleId; this.reason = reason; return this;
        }
        public Builder reasons(List<Decision> reasons) { this.reasons = List.copyOf(reasons); return this; }
        public Builder arguments(JsonNode arguments) {
            this.argsSummary = ArgsSummary.of(arguments);
            this.argsSha256 = ArgsSummary.digest(arguments);
            return this;
        }
        public Builder detail(ObjectNode detail) { this.detail = detail; return this; }

        public AuditRecord build() {
            return new AuditRecord(kind, requestId, agentId, upstream, method, toolName, verdict, stage, ruleId,
                    reason, reasons, argsSummary, argsSha256, traceId, detail);
        }
    }
}
