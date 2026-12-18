package dev.kiselfsecure.gateway.audit;

import dev.kiselfsecure.gateway.support.Canonical;
import dev.kiselfsecure.gateway.support.Json;
import java.nio.ByteBuffer;
import java.time.Instant;
import java.util.ArrayList;
import java.util.Arrays;
import java.util.HashSet;
import java.util.HexFormat;
import java.util.List;
import java.util.Objects;
import java.util.Set;
import org.springframework.stereotype.Component;
import tools.jackson.databind.JsonNode;

/**
 * {@code audit verify} (ADR-004): recomputes every hash from {@code canonical} and {@code prev_hash},
 * finds gaps in seq, and additionally checks that the plain columns still say what the hashed bytes
 * say (an UPDATE of a column alone would otherwise go unnoticed). DECISION entries that allowed a
 * tools/call without a RESULT are reported as warnings.
 */
@Component
public class AuditVerifier {

    public record Report(boolean ok, long entries, long headSeq, String headHash, List<String> errors, List<String> warnings) {}

    private final AuditStore store;

    public AuditVerifier(AuditStore store) {
        this.store = store;
    }

    public Report verify() {
        return verify(store.readAll());
    }

    public static Report verify(List<AuditEntry> entries) {
        List<String> errors = new ArrayList<>();
        List<String> warnings = new ArrayList<>();
        byte[] prev = AuditLog.GENESIS;
        long expectedSeq = 1;
        Set<String> allowedCalls = new HashSet<>();
        Set<String> results = new HashSet<>();
        for (AuditEntry e : entries) {
            if (e.seq() != expectedSeq) {
                errors.add("seq " + e.seq() + ": gap, expected " + expectedSeq);
            }
            expectedSeq = e.seq() + 1;
            if (!Arrays.equals(e.prevHash(), prev)) {
                errors.add("seq " + e.seq() + ": prev_hash does not match the previous entry_hash (chain broken)");
            }
            byte[] expected = Canonical.sha256(ByteBuffer.allocate(e.prevHash().length + e.canonical().length)
                    .put(e.prevHash()).put(e.canonical()).array());
            if (!Arrays.equals(expected, e.entryHash())) {
                errors.add("seq " + e.seq() + ": entry_hash does not match SHA-256(prev_hash || canonical)");
            }
            checkColumns(e, errors);
            if ("DECISION".equals(e.kind()) && "tools/call".equals(e.method()) && "ALLOW".equals(e.verdict())) {
                allowedCalls.add(e.requestId());
            }
            if ("RESULT".equals(e.kind())) {
                results.add(e.requestId());
            }
            prev = e.entryHash();
        }
        for (String id : allowedCalls) {
            if (!results.contains(id)) {
                warnings.add("request " + id + ": DECISION without RESULT");
            }
        }
        AuditEntry head = entries.isEmpty() ? null : entries.getLast();
        return new Report(errors.isEmpty(), entries.size(), head == null ? 0 : head.seq(),
                head == null ? HexFormat.of().formatHex(AuditLog.GENESIS) : HexFormat.of().formatHex(head.entryHash()),
                List.copyOf(errors), List.copyOf(warnings));
    }

    private static void checkColumns(AuditEntry e, List<String> errors) {
        JsonNode c;
        try {
            c = Json.STRICT.readTree(e.canonical());
        } catch (RuntimeException ex) {
            errors.add("seq " + e.seq() + ": canonical is not valid JSON");
            return;
        }
        if (!Arrays.equals(Canonical.bytes(c), e.canonical())) {
            errors.add("seq " + e.seq() + ": canonical bytes are not in RFC 8785 form");
        }
        compare(e, "seq", c.path("seq").asLong(-1) == e.seq(), errors);
        compare(e, "kind", Objects.equals(text(c, "kind"), e.kind()), errors);
        compare(e, "ts", sameInstant(c.path("ts").asString(""), e.ts()), errors);
        compare(e, "request_id", Objects.equals(text(c, "requestId"), e.requestId()), errors);
        compare(e, "agent_id", Objects.equals(text(c, "agentId"), e.agentId()), errors);
        compare(e, "upstream", Objects.equals(text(c, "upstream"), e.upstream()), errors);
        compare(e, "method", Objects.equals(text(c, "method"), e.method()), errors);
        compare(e, "tool_name", Objects.equals(text(c, "toolName"), e.toolName()), errors);
        compare(e, "verdict", Objects.equals(text(c, "verdict"), e.verdict()), errors);
        compare(e, "stage", Objects.equals(text(c, "stage"), e.stage()), errors);
        compare(e, "rule_id", Objects.equals(text(c, "ruleId"), e.ruleId()), errors);
        compare(e, "reason", Objects.equals(text(c, "reason"), e.reason()), errors);
        compare(e, "trace_id", Objects.equals(text(c, "traceId"), e.traceId()), errors);
    }

    private static void compare(AuditEntry e, String column, boolean equal, List<String> errors) {
        if (!equal) {
            errors.add("seq " + e.seq() + ": column " + column + " differs from the hashed canonical entry");
        }
    }

    private static boolean sameInstant(String text, Instant ts) {
        try {
            return Instant.parse(text).equals(ts);
        } catch (RuntimeException e) {
            return false;
        }
    }

    private static String text(JsonNode c, String key) {
        return c.has(key) ? c.get(key).asString() : null;
    }
}
