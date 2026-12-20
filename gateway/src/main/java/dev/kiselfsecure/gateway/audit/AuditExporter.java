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
 *
 * <p>With a signing key (ADR-009) the head line also carries a signed {@code kss-audit-export/v1}
 * statement and the public key, so scripts/verify_audit_export.py can check the whole file without
 * the gateway or its database. The public key in the file is only a convenience: a verifier compares
 * its key id with one published elsewhere.
 */
@Component
public class AuditExporter {

    private final AuditStore store;
    private final AuditSigner signer;

    public AuditExporter(AuditStore store, AuditSigner signer) {
        this.store = store;
        this.signer = signer;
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
        long seq = entries.isEmpty() ? 0 : entries.getLast().seq();
        String hash = hex.formatHex(entries.isEmpty() ? AuditLog.GENESIS : entries.getLast().entryHash());
        String exportedAt = Instant.now().toString();
        h.put("seq", seq);
        h.put("entryHash", hash);
        h.put("exportedAt", exportedAt);
        if (signer.enabled()) {
            ObjectNode signed = Checkpoints.sign(signer,
                    Checkpoints.exportStatement(seq, hash, entries.size(), exportedAt, signer.keyId()));
            signed.put("publicKey", Base64.getEncoder().encodeToString(AuditSigner.rawPublicKey(signer.publicKey())));
            head.set("signed", signed);
        }
        out.println(head);
    }
}
