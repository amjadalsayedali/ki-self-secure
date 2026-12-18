package dev.kiselfsecure.gateway.inspection;

import dev.kiselfsecure.gateway.pipeline.CallContext;
import dev.kiselfsecure.gateway.pipeline.Decision;
import dev.kiselfsecure.gateway.pipeline.InspectionStage;
import dev.kiselfsecure.gateway.pipeline.StageId;
import dev.kiselfsecure.gateway.pipeline.Verdict;
import org.springframework.stereotype.Component;
import tools.jackson.databind.JsonNode;

/**
 * S3 on responses (architektur.md §4.1 step 7, §5.6): secrets ⇒ {@code REDACT SECRET_DETECTED},
 * IBANs ⇒ {@code REDACT PII_REDACTED}. Sensitive data in an object key cannot be cut out without
 * changing the structure, so that response is denied. Requests pass unchanged; S1 checks them.
 */
@Component
public class ResponseInspectionStage implements InspectionStage {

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
        if (!o.changed()) {
            return Decision.allow(StageId.INSPECTION);
        }
        String reason = o.secret() ? "SECRET_DETECTED" : "PII_REDACTED";
        return new Decision(Verdict.REDACT, StageId.INSPECTION, null, reason, o.result());
    }
}
