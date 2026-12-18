package dev.kiselfsecure.gateway.audit;

import static org.assertj.core.api.Assertions.assertThat;

import dev.kiselfsecure.gateway.pipeline.Decision;
import dev.kiselfsecure.gateway.pipeline.StageId;
import dev.kiselfsecure.gateway.support.Json;
import java.nio.charset.StandardCharsets;
import java.util.ArrayList;
import java.util.List;
import java.util.Optional;
import java.util.function.Function;
import org.junit.jupiter.api.Test;

class AuditChainTest {

    /** In-memory store with the same contract as the JDBC store. */
    static final class MemoryStore implements AuditStore {
        final List<AuditEntry> rows = new ArrayList<>();

        @Override
        public synchronized AuditEntry append(Function<Optional<AuditEntry>, AuditEntry> build, String argsSummaryJson) {
            AuditEntry e = build.apply(rows.isEmpty() ? Optional.empty() : Optional.of(rows.getLast()));
            rows.add(e);
            return e;
        }

        @Override
        public List<AuditEntry> readAll() {
            return List.copyOf(rows);
        }

        @Override
        public List<AuditEntry> readAfter(long seq) {
            return rows.stream().filter(r -> r.seq() > seq).toList();
        }
    }

    private final MemoryStore store = new MemoryStore();
    private final AuditLog log = new AuditLog(store);

    private void writeSome() {
        log.append(AuditRecord.of(AuditRecord.Kind.CONFIG_LOADED).detail(Json.object().put("configSha256", "ab")).build());
        log.append(AuditRecord.of(AuditRecord.Kind.DECISION).request("r1", "r1").agent("support-bot")
                .target("mail", "tools/call", "send_email")
                .decision(Decision.deny(StageId.POLICY, "sensitive-data", "PII_DETECTED"))
                .arguments(Json.STRICT.readTree("{\"to\":\"a@example-firma.de\",\"body\":\"DE89 3704 0044 0532 0130 00\"}"))
                .build());
        log.append(AuditRecord.of(AuditRecord.Kind.DECISION).request("r2", "r2").agent("support-bot")
                .target("crm", "tools/call", "lookup_customer").decision(Decision.allow(StageId.POLICY, "crm-read")).build());
        log.append(AuditRecord.of(AuditRecord.Kind.RESULT).request("r2", "r2").agent("support-bot")
                .target("crm", "tools/call", "lookup_customer").decision(Decision.allow(StageId.INSPECTION)).build());
    }

    @Test
    void chainVerifies() {
        writeSome();
        AuditVerifier.Report r = AuditVerifier.verify(store.readAll());
        assertThat(r.errors()).isEmpty();
        assertThat(r.ok()).isTrue();
        assertThat(r.headSeq()).isEqualTo(4);
        assertThat(store.rows.getFirst().prevHash()).isEqualTo(AuditLog.GENESIS);
    }

    @Test
    void argumentValuesAreNotStored() {
        writeSome();
        String canonical = new String(store.rows.get(1).canonical(), StandardCharsets.UTF_8);
        assertThat(canonical).doesNotContain("DE89").doesNotContain("example-firma").contains("argsSha256");
    }

    @Test
    void changedCanonicalBreaksTheChain() {
        writeSome();
        AuditEntry e = store.rows.get(1);
        byte[] tampered = new String(e.canonical(), StandardCharsets.UTF_8).replace("DENY", "ALLO").getBytes(StandardCharsets.UTF_8);
        store.rows.set(1, new AuditEntry(e.seq(), e.kind(), e.requestId(), e.ts(), e.agentId(), e.upstream(), e.method(),
                e.toolName(), e.verdict(), e.stage(), e.ruleId(), e.reason(), e.traceId(), tampered, e.prevHash(), e.entryHash()));
        assertThat(AuditVerifier.verify(store.readAll()).errors()).anyMatch(s -> s.contains("seq 2: entry_hash"));
    }

    @Test
    void changedColumnIsDetected() {
        writeSome();
        AuditEntry e = store.rows.get(1);
        store.rows.set(1, new AuditEntry(e.seq(), e.kind(), e.requestId(), e.ts(), e.agentId(), e.upstream(), e.method(),
                e.toolName(), "ALLOW", e.stage(), e.ruleId(), e.reason(), e.traceId(), e.canonical(), e.prevHash(), e.entryHash()));
        assertThat(AuditVerifier.verify(store.readAll()).errors()).anyMatch(s -> s.contains("column verdict"));
    }

    @Test
    void deletedRowIsDetected() {
        writeSome();
        store.rows.remove(2);
        assertThat(AuditVerifier.verify(store.readAll()).errors())
                .anyMatch(s -> s.contains("gap"))
                .anyMatch(s -> s.contains("chain broken"));
    }

    @Test
    void allowedCallWithoutResultIsAWarning() {
        log.append(AuditRecord.of(AuditRecord.Kind.DECISION).request("r9", "r9").target("crm", "tools/call", "x")
                .decision(Decision.allow(StageId.POLICY)).build());
        AuditVerifier.Report r = AuditVerifier.verify(store.readAll());
        assertThat(r.ok()).isTrue();
        assertThat(r.warnings()).containsExactly("request r9: DECISION without RESULT");
    }
}
