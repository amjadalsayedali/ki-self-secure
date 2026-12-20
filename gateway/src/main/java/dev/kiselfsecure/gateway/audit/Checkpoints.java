package dev.kiselfsecure.gateway.audit;

import dev.kiselfsecure.gateway.support.Canonical;
import dev.kiselfsecure.gateway.support.Json;
import java.util.Base64;
import tools.jackson.databind.JsonNode;
import tools.jackson.databind.node.ObjectNode;

/**
 * The two signed statements of ADR-009. The signature always covers the RFC 8785 bytes of the
 * {@code statement} object, which holds only ASCII strings and integers, so any JSON library that sorts
 * keys and drops whitespace reproduces the same bytes (see scripts/verify_audit_export.py).
 */
public final class Checkpoints {

    /** Inside the chain: "everything up to seq N has hash H". */
    public static final String CHECKPOINT_TYPE = "kss-audit-checkpoint/v1";
    /** Head line of an export: "this export ends at seq N with hash H". */
    public static final String EXPORT_TYPE = "kss-audit-export/v1";

    private Checkpoints() {}

    static ObjectNode checkpointStatement(long seq, String entryHashHex, String keyId) {
        ObjectNode s = Json.object();
        s.put("type", CHECKPOINT_TYPE);
        s.put("seq", seq);
        s.put("entryHash", entryHashHex);
        s.put("keyId", keyId);
        return s;
    }

    static ObjectNode exportStatement(long seq, String entryHashHex, long entries, String exportedAt, String keyId) {
        ObjectNode s = Json.object();
        s.put("type", EXPORT_TYPE);
        s.put("seq", seq);
        s.put("entryHash", entryHashHex);
        s.put("entries", entries);
        s.put("exportedAt", exportedAt);
        s.put("keyId", keyId);
        return s;
    }

    /** {@code {"statement": ..., "signature": base64}}. */
    static ObjectNode sign(AuditSigner signer, ObjectNode statement) {
        ObjectNode signed = Json.object();
        signed.set("statement", statement);
        signed.put("signature", Base64.getEncoder().encodeToString(signer.sign(Canonical.bytes(statement))));
        return signed;
    }

    static byte[] signature(JsonNode signed) {
        return Base64.getDecoder().decode(signed.path("signature").asString(""));
    }
}
