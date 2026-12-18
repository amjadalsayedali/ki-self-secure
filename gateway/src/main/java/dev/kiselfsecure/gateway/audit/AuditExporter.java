package dev.kiselfsecure.gateway.audit;

import dev.kiselfsecure.gateway.support.Json;
import java.io.PrintStream;
import java.time.Instant;
import java.util.Base64;
import java.util.HexFormat;
import java.util.List;
import org.springframework.stereotype.Component;
import tools.jackson.databind.node.ObjectNode;

/**
 * {@code audit export} (ADR-004): JSON Lines, one entry per line with the exact hashed bytes, and a
 * final head line (seq, hash, time) to store outside the server. Comparing a saved head later also
 * detects a truncated end.
 */
@Component
public class AuditExporter {

    private final AuditStore store;

    public AuditExporter(AuditStore store) {
        this.store = store;
    }

    public void export(PrintStream out) {
        List<AuditEntry> entries = store.readAll();
        HexFormat hex = HexFormat.of();
        for (AuditEntry e : entries) {
            ObjectNode line = Json.object();
            line.put("seq", e.seq());
            line.set("entry", Json.STRICT.readTree(e.canonical()));
            line.put("canonicalBase64", Base64.getEncoder().encodeToString(e.canonical()));
            line.put("prevHash", hex.formatHex(e.prevHash()));
            line.put("entryHash", hex.formatHex(e.entryHash()));
            out.println(line);
        }
        ObjectNode head = Json.object();
        ObjectNode h = head.putObject("head");
        h.put("seq", entries.isEmpty() ? 0 : entries.getLast().seq());
        h.put("entryHash", hex.formatHex(entries.isEmpty() ? AuditLog.GENESIS : entries.getLast().entryHash()));
        h.put("exportedAt", Instant.now().toString());
        out.println(head);
    }
}
