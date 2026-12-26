package dev.kiselfsecure.gateway.live;

import dev.kiselfsecure.gateway.audit.AuditLog;
import dev.kiselfsecure.gateway.support.Json;
import java.nio.charset.StandardCharsets;
import java.time.OffsetDateTime;
import java.util.List;
import java.util.Map;
import java.util.TreeMap;
import org.springframework.jdbc.core.simple.JdbcClient;
import tools.jackson.databind.JsonNode;
import tools.jackson.databind.node.ArrayNode;
import tools.jackson.databind.node.ObjectNode;

/**
 * Reads the audit log for the live view. Everything shown comes from stored entries, so the page cannot
 * claim more than the log proves. Argument values are not in the log and therefore never here either.
 *
 * <p>Totals are folded forward from the last seen seq, so a poll does not count the whole table again.
 * That is safe because the chain is append-only and seq is assigned under a lock (ADR-004).
 */
final class LiveFeed {

    static final int MAX_ENTRIES = 200;

    private final JdbcClient jdbc;
    private final AuditLog audit;

    private long countedTo;
    private long checked;
    private final Map<String, Long> blocked = new TreeMap<>();
    private final Map<String, Long> cleaned = new TreeMap<>();

    LiveFeed(JdbcClient jdbc, AuditLog audit) {
        this.jdbc = jdbc;
        this.audit = audit;
    }

    /** Entries after {@code after} (the newest {@value #MAX_ENTRIES}), oldest first, with totals up to {@code head}. */
    synchronized ObjectNode read(long after) {
        long head = jdbc.sql("SELECT coalesce(max(seq), 0) FROM audit_entry").query(Long.class).single();
        count(head);

        ObjectNode out = Json.object();
        out.put("head", head);
        // Same condition as the auditChain health indicator: a tampered chain means every call is denied.
        out.put("healthy", audit.tampered() == null);
        jdbc.sql("SELECT ts FROM audit_entry WHERE seq = 1").query(OffsetDateTime.class).optional()
                .ifPresent(ts -> out.put("since", ts.toInstant().toString()));
        ObjectNode totals = out.putObject("totals");
        totals.put("checked", checked);
        ObjectNode b = totals.putObject("blocked");
        blocked.forEach(b::put);
        ObjectNode c = totals.putObject("cleaned");
        cleaned.forEach(c::put);

        List<byte[]> rows = jdbc.sql("""
                SELECT canonical FROM audit_entry
                WHERE seq > :after AND seq <= :head AND kind <> 'CHECKPOINT'
                ORDER BY seq DESC LIMIT :max
                """).param("after", after).param("head", head).param("max", MAX_ENTRIES)
                .query((rs, i) -> rs.getBytes(1)).list();
        ArrayNode entries = out.putArray("entries");
        rows.reversed().forEach(r -> entries.add(entry(Json.STRICT.readTree(new String(r, StandardCharsets.UTF_8)))));
        return out;
    }

    private void count(long head) {
        if (head <= countedTo) {
            return;
        }
        // One checked request is one tools/call decision or one message refused before that. Listing tools is
        // not counted, and neither are self-tests: they must not make the numbers look better.
        jdbc.sql("""
                SELECT kind, verdict, coalesce(reason, kind) AS reason, count(*) AS n FROM audit_entry
                WHERE seq > :from AND seq <= :to AND agent_id IS DISTINCT FROM :selfTest
                  AND ((kind = 'DECISION' AND method = 'tools/call') OR kind IN ('RESULT', 'PROTOCOL'))
                GROUP BY 1, 2, 3
                """).param("from", countedTo).param("to", head).param("selfTest", SelfTest.AGENT)
                .query((rs, i) -> {
                    long n = rs.getLong("n");
                    String verdict = rs.getString("verdict");
                    if (!"RESULT".equals(rs.getString("kind"))) {
                        checked += n;
                    }
                    if ("REDACT".equals(verdict)) {
                        cleaned.merge(rs.getString("reason"), n, Long::sum);
                    } else if (!"ALLOW".equals(verdict)) {
                        blocked.merge(rs.getString("reason"), n, Long::sum);
                    }
                    return n;
                }).list();
        countedTo = head;
    }

    private static ObjectNode entry(JsonNode c) {
        ObjectNode e = Json.object();
        e.put("seq", c.path("seq").asLong());
        for (String key : List.of("kind", "ts", "requestId", "agentId", "upstream", "method", "toolName", "verdict",
                "ruleId", "reason")) {
            if (c.hasNonNull(key)) {
                e.set(key, c.get(key));
            }
        }
        if (SelfTest.AGENT.equals(c.path("agentId").asString(""))) {
            e.put("selfTest", true);
        }
        if (c.path("detail").path("hiddenTools").isArray()) {
            e.set("hiddenTools", c.path("detail").get("hiddenTools"));
        }
        return e;
    }
}
