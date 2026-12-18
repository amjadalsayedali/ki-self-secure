package dev.kiselfsecure.gateway.audit;

import java.sql.ResultSet;
import java.sql.SQLException;
import java.time.OffsetDateTime;
import java.time.ZoneOffset;
import java.util.List;
import java.util.Optional;
import java.util.function.Function;
import org.springframework.jdbc.core.simple.JdbcClient;
import org.springframework.stereotype.Component;
import org.springframework.transaction.support.TransactionTemplate;

/**
 * PostgreSQL store (ADR-004): synchronous, one transaction per entry under
 * {@code pg_advisory_xact_lock}, so concurrent requests cannot fork the chain.
 */
@Component
public class JdbcAuditStore implements AuditStore {

    /** Arbitrary constant lock key for the audit chain ("KSSAUDIT"). */
    static final long LOCK_KEY = 0x4B53534155444954L;

    private static final String COLUMNS = "seq, kind, request_id, ts, agent_id, upstream, method, tool_name, verdict, "
            + "stage, rule_id, reason, trace_id, canonical, prev_hash, entry_hash";

    private final JdbcClient jdbc;
    private final TransactionTemplate tx;

    public JdbcAuditStore(JdbcClient jdbc, TransactionTemplate tx) {
        this.jdbc = jdbc;
        this.tx = tx;
    }

    @Override
    public AuditEntry append(Function<Optional<AuditEntry>, AuditEntry> build, String argsSummaryJson) {
        return tx.execute(status -> {
            jdbc.sql("SELECT pg_advisory_xact_lock(:key)").param("key", LOCK_KEY).query((rs, i) -> 1).list();
            Optional<AuditEntry> head = jdbc.sql("SELECT " + COLUMNS + " FROM audit_entry ORDER BY seq DESC LIMIT 1")
                    .query(JdbcAuditStore::map).optional();
            AuditEntry e = build.apply(head);
            jdbc.sql("""
                    INSERT INTO audit_entry (seq, kind, request_id, ts, agent_id, upstream, method, tool_name, verdict,
                        stage, rule_id, reason, args_summary, trace_id, canonical, prev_hash, entry_hash)
                    VALUES (:seq, :kind, :requestId, :ts, :agentId, :upstream, :method, :toolName, :verdict,
                        :stage, :ruleId, :reason, CAST(:args AS jsonb), :traceId, :canonical, :prevHash, :entryHash)
                    """)
                    .param("seq", e.seq())
                    .param("kind", e.kind())
                    .param("requestId", e.requestId())
                    .param("ts", OffsetDateTime.ofInstant(e.ts(), ZoneOffset.UTC))
                    .param("agentId", e.agentId())
                    .param("upstream", e.upstream())
                    .param("method", e.method())
                    .param("toolName", e.toolName())
                    .param("verdict", e.verdict())
                    .param("stage", e.stage())
                    .param("ruleId", e.ruleId())
                    .param("reason", e.reason())
                    .param("args", argsSummaryJson)
                    .param("traceId", e.traceId())
                    .param("canonical", e.canonical())
                    .param("prevHash", e.prevHash())
                    .param("entryHash", e.entryHash())
                    .update();
            return e;
        });
    }

    @Override
    public List<AuditEntry> readAll() {
        return readAfter(0);
    }

    @Override
    public List<AuditEntry> readAfter(long seq) {
        return jdbc.sql("SELECT " + COLUMNS + " FROM audit_entry WHERE seq > :seq ORDER BY seq")
                .param("seq", seq).query(JdbcAuditStore::map).list();
    }

    private static AuditEntry map(ResultSet rs, int row) throws SQLException {
        return new AuditEntry(rs.getLong("seq"), rs.getString("kind"), rs.getString("request_id"),
                rs.getObject("ts", OffsetDateTime.class).toInstant(), rs.getString("agent_id"), rs.getString("upstream"),
                rs.getString("method"), rs.getString("tool_name"), rs.getString("verdict"), rs.getString("stage"),
                rs.getString("rule_id"), rs.getString("reason"), rs.getString("trace_id"),
                rs.getBytes("canonical"), rs.getBytes("prev_hash"), rs.getBytes("entry_hash"));
    }
}
