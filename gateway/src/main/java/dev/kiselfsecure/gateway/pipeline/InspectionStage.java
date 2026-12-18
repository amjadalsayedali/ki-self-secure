package dev.kiselfsecure.gateway.pipeline;

import tools.jackson.databind.JsonNode;

/** Stage contract (architektur.md §5.2). Requests are never modified, only allowed or blocked. */
public interface InspectionStage {

    StageId id();

    Decision onRequest(CallContext ctx);

    default Decision onResponse(CallContext ctx, JsonNode result) {
        return Decision.allow(id());
    }
}
