package dev.kiselfsecure.gateway.pipeline;

import java.time.Instant;
import tools.jackson.databind.JsonNode;

/** One tools/call as the stages see it. Stages must not modify {@code arguments}. */
public record CallContext(String agentId, String upstream, String method, String toolName,
                          JsonNode arguments, Instant receivedAt, String requestId, String traceId) {}
