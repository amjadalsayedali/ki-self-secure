package dev.kiselfsecure.gateway.inspection;

import dev.kiselfsecure.gateway.pipeline.CallContext;
import dev.kiselfsecure.gateway.pipeline.Decision;
import dev.kiselfsecure.gateway.pipeline.InspectionStage;
import dev.kiselfsecure.gateway.pipeline.StageId;
import dev.kiselfsecure.gateway.pipeline.Verdict;
import org.springframework.stereotype.Component;
import tools.jackson.databind.JsonNode;
import tools.jackson.databind.node.ArrayNode;
import tools.jackson.databind.node.ObjectNode;

/**
 * S3 on responses (architektur.md §4.1 step 7, §5.6; ADR-003): secrets ⇒ {@code SECRET_DETECTED},
 * IBANs ⇒ {@code PII_REDACTED}, injection sentences ⇒ {@code INJECTION_PATTERN}, all as
 * {@code REDACT}. The reason is the strictest one found; {@code _meta["dev.kiselfsecure/redactions"]}
 * lists every reason with its count. A secret or IBAN in an object key cannot be cut out without
 * changing the structure, so that response is denied. Requests pass unchanged; S1 checks them.
 */
@Component
public class ResponseInspectionStage implements InspectionStage {

    /** Client-visible list of redactions: {@code [{"reason": "...", "count": n}]}. */
    public static final String META_REDACTIONS = "dev.kiselfsecure/redactions";

    /**
     * Audit detail (reasons, counts, injection pattern ids). The dispatcher moves it into the RESULT
     * audit entry and removes it before the result reaches the agent.
     */
    public static final String META_AUDIT = "dev.kiselfsecure/audit";

    /** Our namespace in {@code _meta}; the dispatcher removes it from upstream results so they cannot fake it. */
    public static final String META_PREFIX = "dev.kiselfsecure/";

    private final ResponseRedactor redactor;

    public ResponseInspectionStage(ResponseRedactor redactor) {
        this.redactor = redactor;
    }

    @Override
    public StageId id() {
        return StageId.INSPECTION;
    }

    @Override
    public Decision onRequest(CallContext ctx) {
        return Decision.allow(StageId.INSPECTION);
    }

    @Override
    public Decision onResponse(CallContext ctx, JsonNode result) {
        ResponseRedactor.Outcome o = redactor.redact(result);
        if (o.keyReason() != null) {
            return Decision.deny(StageId.INSPECTION, null, o.keyReason());
        }
        if (!o.changed() || !(o.result() instanceof ObjectNode redacted)) {
            return Decision.allow(StageId.INSPECTION);
        }
        ObjectNode meta = redacted.has("_meta") && redacted.get("_meta").isObject()
                ? (ObjectNode) redacted.get("_meta") : redacted.putObject("_meta");
        ArrayNode list = meta.putArray(META_REDACTIONS);
        o.counts().forEach((reason, n) -> list.addObject().put("reason", reason).put("count", n));
        ObjectNode audit = meta.putObject(META_AUDIT);
        audit.set("redactions", list.deepCopy());
        if (!o.injectionHits().isEmpty()) {
            ObjectNode patterns = audit.putObject("injectionPatterns");
            o.injectionHits().forEach(patterns::put);
        }
        return new Decision(Verdict.REDACT, StageId.INSPECTION, null, o.reason(), redacted);
    }

    /** Removes and returns the audit detail from a redacted result; null if there is none. */
    public static ObjectNode takeAuditDetail(ObjectNode result) {
        if (result.path("_meta") instanceof ObjectNode meta && meta.remove(META_AUDIT) instanceof ObjectNode detail) {
            return detail;
        }
        return null;
    }

    /** Removes every {@value #META_PREFIX} key an upstream put into {@code _meta}. */
    public static void stripOwnMeta(ObjectNode result) {
        if (result.path("_meta") instanceof ObjectNode meta) {
            meta.propertyNames().stream().filter(k -> k.startsWith(META_PREFIX)).toList().forEach(meta::remove);
        }
    }
}
