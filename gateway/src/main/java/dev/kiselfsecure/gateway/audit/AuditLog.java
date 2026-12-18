package dev.kiselfsecure.gateway.audit;

import dev.kiselfsecure.gateway.pipeline.Decision;
import dev.kiselfsecure.gateway.support.Canonical;
import dev.kiselfsecure.gateway.support.Json;
import java.nio.ByteBuffer;
import java.time.Clock;
import java.time.Instant;
import java.time.temporal.ChronoUnit;
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.stereotype.Component;
import tools.jackson.databind.node.ArrayNode;
import tools.jackson.databind.node.ObjectNode;

/**
 * Appends to the hash chain (ADR-004): {@code entry_hash = SHA-256(prev_hash || canonical)}, where
 * {@code canonical} is the RFC 8785 JSON of all fields including seq and the timestamp, truncated to
 * microseconds before hashing so the database round trip does not change it.
 */
@Component
public class AuditLog {

    public static final byte[] GENESIS = new byte[32];

    private final AuditStore store;
    private final Clock clock;

    @Autowired
    public AuditLog(AuditStore store) {
        this(store, Clock.systemUTC());
    }

    public AuditLog(AuditStore store, Clock clock) {
        this.store = store;
        this.clock = clock;
    }

    /** Synchronous. Throws if the entry could not be stored: callers fail closed. */
    public AuditEntry append(AuditRecord r) {
        String argsJson = r.argsSummary() != null ? r.argsSummary().toString() : null;
        return store.append(head -> {
            long seq = head.map(h -> h.seq() + 1).orElse(1L);
            byte[] prev = head.map(AuditEntry::entryHash).orElse(GENESIS);
            Instant ts = clock.instant().truncatedTo(ChronoUnit.MICROS);
            byte[] canonical = Canonical.bytes(canonicalNode(seq, ts, r));
            byte[] hash = Canonical.sha256(ByteBuffer.allocate(prev.length + canonical.length).put(prev).put(canonical).array());
            return new AuditEntry(seq, r.kind().name(), r.requestId(), ts, r.agentId(), r.upstream(), r.method(),
                    r.toolName(), r.verdict(), r.stage(), r.ruleId(), r.reason(), r.traceId(), canonical, prev, hash);
        }, argsJson);
    }

    static ObjectNode canonicalNode(long seq, Instant ts, AuditRecord r) {
        ObjectNode n = Json.object();
        n.put("seq", seq);
        n.put("kind", r.kind().name());
        n.put("ts", ts.toString());
        putIfSet(n, "requestId", r.requestId());
        putIfSet(n, "agentId", r.agentId());
        putIfSet(n, "upstream", r.upstream());
        putIfSet(n, "method", r.method());
        putIfSet(n, "toolName", r.toolName());
        putIfSet(n, "verdict", r.verdict());
        putIfSet(n, "stage", r.stage());
        putIfSet(n, "ruleId", r.ruleId());
        putIfSet(n, "reason", r.reason());
        putIfSet(n, "traceId", r.traceId());
        if (r.reasons() != null && !r.reasons().isEmpty()) {
            ArrayNode arr = n.putArray("reasons");
            for (Decision d : r.reasons()) {
                ObjectNode o = arr.addObject();
                o.put("verdict", d.verdict().name());
                putIfSet(o, "stage", d.stage() != null ? d.stage().name() : null);
                putIfSet(o, "ruleId", d.ruleId());
                putIfSet(o, "reason", d.reason());
            }
        }
        if (r.argsSummary() != null) {
            n.set("argsSummary", r.argsSummary());
        }
        putIfSet(n, "argsSha256", r.argsSha256());
        if (r.detail() != null) {
            n.set("detail", r.detail());
        }
        return n;
    }

    private static void putIfSet(ObjectNode n, String key, String value) {
        if (value != null) {
            n.put(key, value);
        }
    }
}
