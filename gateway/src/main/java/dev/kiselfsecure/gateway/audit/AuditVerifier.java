package dev.kiselfsecure.gateway.audit;

import dev.kiselfsecure.gateway.support.Canonical;
import dev.kiselfsecure.gateway.support.Json;
import java.nio.ByteBuffer;
import java.security.PublicKey;
import java.time.Instant;
import java.util.ArrayList;
import java.util.Arrays;
import java.util.HashSet;
import java.util.HexFormat;
import java.util.List;
import java.util.Map;
import java.util.Objects;
import java.util.Optional;
import java.util.Set;
import org.springframework.stereotype.Component;
import tools.jackson.databind.JsonNode;

/**
 * {@code audit verify} (ADR-004): recomputes every hash from {@code canonical} and {@code prev_hash},
 * finds gaps in seq, and additionally checks that the plain columns still say what the hashed bytes
 * say (an UPDATE of a column alone would otherwise go unnoticed). DECISION entries that allowed a
 * tools/call without a RESULT are reported as warnings.
 *
 * <p>Signed CHECKPOINT entries (ADR-009) are checked against the trusted public keys: right type, they
 * sign exactly the entry before them, the key is known and the Ed25519 signature is valid. Runs of more
 * than {@code checkpoint-every} entries without a valid checkpoint are reported. After a start with a
 * signing key (CONFIG_LOADED with {@code auditKeyId}) the gateway signs at least every
 * {@code checkpoint-every} entries, so a run of more than twice that is an error: it is what a chain
 * looks like whose later checkpoints were deleted. With an anchor (seq and hash of the last own
 * checkpoint, kept outside the database) the chain must still contain that entry with that hash;
 * this is the only check that catches a rollback to an older checkpoint.
 */
@Component
public class AuditVerifier {

    /** {@code anchor}: "seq N, found" or similar when an anchor was checked, otherwise null. */
    public record Report(boolean ok, long entries, long headSeq, String headHash, long checkpoints,
                         long signedThroughSeq, String anchor, List<String> errors, List<String> warnings) {}

    private final AuditStore store;
    private final AuditLog log;

    public AuditVerifier(AuditStore store, AuditLog log) {
        this.store = store;
        this.log = log;
    }

    public Report verify() {
        return verify(store.readAll(), log.signer().trustedKeys(), log.checkpointEvery(), log.anchor().read());
    }

    /** Without keys: hashes and columns only; checkpoints are reported as unchecked. */
    public static Report verify(List<AuditEntry> entries) {
        return verify(entries, Map.of(), AuditLog.DEFAULT_CHECKPOINT_EVERY);
    }

    public static Report verify(List<AuditEntry> entries, Map<String, PublicKey> keys, int checkpointEvery) {
        return verify(entries, keys, checkpointEvery, Optional.empty());
    }

    public static Report verify(List<AuditEntry> entries, Map<String, PublicKey> keys, int checkpointEvery,
                                Optional<AuditAnchor.Anchor> anchor) {
        List<String> errors = new ArrayList<>();
        List<String> warnings = new ArrayList<>();
        byte[] prev = AuditLog.GENESIS;
        long expectedSeq = 1;
        Set<String> allowedCalls = new HashSet<>();
        Set<String> results = new HashSet<>();
        long checkpoints = 0;
        long signedThrough = 0;
        long unsignedRun = 0;
        long runStart = 1;
        boolean keyedRegion = false;
        long keyedUnsigned = 0;
        boolean anchorFound = false;
        boolean uncheckedCheckpoint = false;
        for (AuditEntry e : entries) {
            if (anchor.isPresent() && e.seq() == anchor.get().seq()) {
                anchorFound = true;
                if (!Arrays.equals(e.entryHash(), anchor.get().entryHash())) {
                    errors.add("seq " + e.seq() + ": entry_hash differs from the anchor outside the database "
                            + "(chain rolled back or rewritten)");
                }
            }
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
            if ("CONFIG_LOADED".equals(e.kind())) {
                keyedRegion = startedWithKey(e);
            }
            if ("CHECKPOINT".equals(e.kind())) {
                if (keys.isEmpty()) {
                    uncheckedCheckpoint = true;
                } else if (checkCheckpoint(e, keys, errors)) {
                    checkpoints++;
                    signedThrough = e.seq() - 1;
                    reportRun(runStart, unsignedRun, keyedUnsigned, checkpointEvery, errors, warnings);
                    unsignedRun = 0;
                    keyedUnsigned = 0;
                    runStart = e.seq() + 1;
                }
            } else {
                unsignedRun++;
                if (keyedRegion) {
                    keyedUnsigned++;
                }
            }
            prev = e.entryHash();
        }
        if (uncheckedCheckpoint) {
            warnings.add("signed checkpoints present but not checked: no public key configured (ADR-009)");
        }
        if (!keys.isEmpty()) {
            if (checkpoints == 0 && unsignedRun > checkpointEvery) {
                errors.add("no valid signed checkpoint in " + unsignedRun + " entries although a signing key is "
                        + "configured: the chain may have been rewritten without the key");
            } else {
                reportRun(runStart, unsignedRun, keyedUnsigned, checkpointEvery, errors, warnings);
            }
        }
        if (anchor.isPresent() && !anchorFound) {
            errors.add("the chain ends before seq " + anchor.get().seq() + ", the anchored checkpoint outside the "
                    + "database (chain truncated or rolled back)");
        }
        for (String id : allowedCalls) {
            if (!results.contains(id)) {
                warnings.add("request " + id + ": DECISION without RESULT");
            }
        }
        AuditEntry head = entries.isEmpty() ? null : entries.getLast();
        return new Report(errors.isEmpty(), entries.size(), head == null ? 0 : head.seq(),
                head == null ? HexFormat.of().formatHex(AuditLog.GENESIS) : HexFormat.of().formatHex(head.entryHash()),
                checkpoints, signedThrough,
                anchor.map(a -> "seq " + a.seq() + " " + a.entryHashHex()).orElse(null),
                List.copyOf(errors), List.copyOf(warnings));
    }

    /** {@code keyed}: entries of the run written after a start with a signing key. */
    private static void reportRun(long start, long length, long keyed, int every,
                                  List<String> errors, List<String> warnings) {
        String text = "seq " + start + " to " + (start + length - 1) + ": " + length
                + " entries without a signed checkpoint (expected one at least every " + every + ")";
        if (keyed > 2L * every) {
            errors.add(text + " after a start with a signing key: later checkpoints may have been deleted");
        } else if (length > every) {
            warnings.add(text);
        }
    }

    private static boolean startedWithKey(AuditEntry e) {
        try {
            return Json.STRICT.readTree(e.canonical()).path("detail").hasNonNull("auditKeyId");
        } catch (RuntimeException ex) {
            return false;
        }
    }

    /**
     * Null if {@code tail} (the entries from the anchor's seq on, in order) starts with the anchored
     * entry, runs gap-free with valid hashes and ends at {@code headSeq}; otherwise what is wrong.
     */
    static String anchorProblem(List<AuditEntry> tail, AuditAnchor.Anchor anchor, long headSeq) {
        if (tail.isEmpty() || tail.getFirst().seq() != anchor.seq()) {
            return "seq " + anchor.seq() + " (last own checkpoint) is no longer in the chain";
        }
        if (!Arrays.equals(tail.getFirst().entryHash(), anchor.entryHash())) {
            return "seq " + anchor.seq() + " has a different hash than the last own checkpoint";
        }
        AuditEntry prev = tail.getFirst();
        for (AuditEntry e : tail.subList(1, tail.size())) {
            byte[] expected = Canonical.sha256(ByteBuffer.allocate(e.prevHash().length + e.canonical().length)
                    .put(e.prevHash()).put(e.canonical()).array());
            if (e.seq() != prev.seq() + 1 || !Arrays.equals(e.prevHash(), prev.entryHash())
                    || !Arrays.equals(expected, e.entryHash())) {
                return "chain broken at seq " + e.seq() + " after the last own checkpoint";
            }
            prev = e;
        }
        if (prev.seq() != headSeq) {
            return "head seq " + headSeq + " does not follow from the last own checkpoint";
        }
        return null;
    }

    /** The last checkpoint in {@code entries} that is valid and signed with {@code keyId}. */
    static Optional<AuditAnchor.Anchor> lastOwnCheckpoint(List<AuditEntry> entries, Map<String, PublicKey> keys,
                                                          String keyId) {
        for (int i = entries.size() - 1; i >= 0; i--) {
            AuditEntry e = entries.get(i);
            if (!"CHECKPOINT".equals(e.kind())) {
                continue;
            }
            List<String> ignored = new ArrayList<>();
            PublicKey own = keys.get(keyId);
            if (own != null && checkCheckpoint(e, Map.of(keyId, own), ignored)) {
                return Optional.of(new AuditAnchor.Anchor(e.seq(), e.entryHash()));
            }
        }
        return Optional.empty();
    }

    /** True if the checkpoint is valid; otherwise adds the reason to {@code errors}. */
    private static boolean checkCheckpoint(AuditEntry e, Map<String, PublicKey> keys, List<String> errors) {
        JsonNode signed;
        try {
            signed = Json.STRICT.readTree(e.canonical()).path("detail");
        } catch (RuntimeException ex) {
            return false; // already reported by checkColumns
        }
        JsonNode st = signed.path("statement");
        String where = "seq " + e.seq() + ": checkpoint ";
        if (!st.isObject() || !Checkpoints.CHECKPOINT_TYPE.equals(st.path("type").asString(""))) {
            errors.add(where + "has no " + Checkpoints.CHECKPOINT_TYPE + " statement");
            return false;
        }
        if (st.path("seq").asLong(-1) != e.seq() - 1
                || !HexFormat.of().formatHex(e.prevHash()).equals(st.path("entryHash").asString(""))) {
            errors.add(where + "does not sign the entry before it");
            return false;
        }
        PublicKey key = keys.get(st.path("keyId").asString(""));
        if (key == null) {
            errors.add(where + "is signed by unknown key " + st.path("keyId").asString(""));
            return false;
        }
        byte[] sig;
        try {
            sig = Checkpoints.signature(signed);
        } catch (IllegalArgumentException ex) {
            sig = new byte[0];
        }
        if (!AuditSigner.verify(key, Canonical.bytes(st), sig)) {
            errors.add(where + "has an invalid Ed25519 signature");
            return false;
        }
        return true;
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
