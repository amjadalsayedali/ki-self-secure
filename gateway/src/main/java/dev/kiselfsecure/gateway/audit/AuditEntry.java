package dev.kiselfsecure.gateway.audit;

import java.time.Instant;

/** One stored row of the hash chain (ADR-004). {@code canonical} are exactly the hashed bytes. */
public record AuditEntry(long seq, String kind, String requestId, Instant ts, String agentId, String upstream,
                         String method, String toolName, String verdict, String stage, String ruleId,
                         String reason, String traceId, byte[] canonical, byte[] prevHash, byte[] entryHash) {}
