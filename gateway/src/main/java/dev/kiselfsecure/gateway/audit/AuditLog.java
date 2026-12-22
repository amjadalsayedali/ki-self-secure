package dev.kiselfsecure.gateway.audit;

import dev.kiselfsecure.gateway.pipeline.Decision;
import dev.kiselfsecure.gateway.support.Canonical;
import dev.kiselfsecure.gateway.support.Json;
import java.nio.ByteBuffer;
import java.time.Clock;
import java.time.Instant;
import java.time.temporal.ChronoUnit;
import java.util.HexFormat;
import java.util.Optional;
import java.util.List;
import java.util.concurrent.atomic.AtomicInteger;
import java.util.concurrent.atomic.AtomicReference;
import org.slf4j.Logger;
import org.slf4j.LoggerFactory;
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.beans.factory.annotation.Value;
import org.springframework.stereotype.Component;
import tools.jackson.databind.node.ArrayNode;
import tools.jackson.databind.node.ObjectNode;

/**
 * Appends to the hash chain (ADR-004): {@code entry_hash = SHA-256(prev_hash || canonical)}, where
 * {@code canonical} is the RFC 8785 JSON of all fields including seq and the timestamp, truncated to
 * microseconds before hashing so the database round trip does not change it.
 *
 * <p>With a signing key (ADR-009) it appends a signed {@code CHECKPOINT} entry after every
 * {@code kss.audit.checkpoint-every} entries and once after each start. A checkpoint signs the hash of
 * the entry before it, so every earlier entry is covered by a signature the database cannot forge.
 *
 * <p>Before signing, it checks the chain against the {@link AuditAnchor} outside the database: the last
 * own checkpoint must still be in the chain with the same hash, and the chain must run gap-free from
 * there to the head. If not, it does not sign, reports the audit log as tampered (health DOWN) and
 * every further append fails, so calls are denied (fail closed). At start this stops the gateway.
 */
@Component
public class AuditLog {

    public static final byte[] GENESIS = new byte[32];

    public static final int DEFAULT_CHECKPOINT_EVERY = 100;

    private static final Logger log = LoggerFactory.getLogger(AuditLog.class);

    private final AuditStore store;
    private final Clock clock;
    private final AuditSigner signer;
    private final int checkpointEvery;
    private final AuditAnchor anchor;
    private final AtomicInteger sinceCheckpoint = new AtomicInteger();
    private final AtomicReference<String> tampered = new AtomicReference<>();

    @Autowired
    public AuditLog(AuditStore store, AuditSigner signer, AuditAnchor anchor,
                    @Value("${kss.audit.checkpoint-every:" + DEFAULT_CHECKPOINT_EVERY + "}") int checkpointEvery) {
        this(store, Clock.systemUTC(), signer, anchor, checkpointEvery);
    }

    public AuditLog(AuditStore store) {
        this(store, Clock.systemUTC());
    }

    public AuditLog(AuditStore store, Clock clock) {
        this(store, clock, AuditSigner.disabled(), DEFAULT_CHECKPOINT_EVERY);
    }

    public AuditLog(AuditStore store, Clock clock, AuditSigner signer, int checkpointEvery) {
        this(store, clock, signer, AuditAnchor.none(), checkpointEvery);
    }

    public AuditLog(AuditStore store, Clock clock, AuditSigner signer, AuditAnchor anchor, int checkpointEvery) {
        if (checkpointEvery < 1) {
            throw new IllegalArgumentException("kss.audit.checkpoint-every must be at least 1");
        }
        this.store = store;
        this.clock = clock;
        this.signer = signer;
        this.checkpointEvery = checkpointEvery;
        this.anchor = anchor;
    }

    /**
     * Synchronous. Throws if the entry could not be stored: callers fail closed. A failed checkpoint
     * after a stored entry is only logged, because the entry itself is safe and verify reports the gap.
     */
    public AuditEntry append(AuditRecord r) {
        failIfTampered();
        String argsJson = r.argsSummary() != null ? r.argsSummary().toString() : null;
        AuditEntry e = store.append(head -> build(head, r), argsJson);
        if (signer.enabled() && sinceCheckpoint.incrementAndGet() >= checkpointEvery) {
            try {
                checkpoint();
            } catch (AuditTamperedException ex) {
                // Already recorded in tampered(); this entry is stored, the next append fails closed.
            } catch (RuntimeException ex) {
                log.warn("audit checkpoint after seq {} failed: {}", e.seq(), ex.toString());
            }
        }
        return e;
    }

    /**
     * Appends a signed CHECKPOINT over the current head, after checking the chain against the anchor.
     * Empty if signing is off. Throws {@link AuditTamperedException} if the chain no longer matches.
     */
    public Optional<AuditEntry> checkpoint() {
        if (!signer.enabled()) {
            return Optional.empty();
        }
        failIfTampered();
        sinceCheckpoint.set(0);
        AuditEntry cp;
        try {
            // The lock is held while the chain is checked and the head is read, so nothing can be
            // slipped in between the check and the signature.
            cp = store.append(head -> {
                AuditEntry h = head.orElseThrow(() -> new IllegalStateException("nothing to sign"));
                String problem = anchorProblem(h);
                if (problem != null) {
                    throw new AuditTamperedException(problem);
                }
                String keyId = signer.keyId();
            var signed = Checkpoints.sign(signer,
                    Checkpoints.checkpointStatement(h.seq(), HexFormat.of().formatHex(h.entryHash()), keyId));
                return build(head, AuditRecord.of(AuditRecord.Kind.CHECKPOINT).detail(signed).build());
            }, null);
        } catch (AuditTamperedException ex) {
            if (tampered.compareAndSet(null, ex.reason())) {
                log.error("AUDIT CHAIN TAMPERED, not signing and denying all calls: {}", ex.reason());
            }
            throw ex;
        }
        anchor.write(new AuditAnchor.Anchor(cp.seq(), cp.entryHash()));
        return Optional.of(cp);
    }

    /**
     * Null if the chain from the anchor to {@code head} is intact. Without an anchor file yet, the
     * last valid own checkpoint in the chain serves as the starting point (first start with an anchor
     * volume); without any, there is nothing to compare against.
     */
    private String anchorProblem(AuditEntry head) {
        if (!anchor.enabled()) {
            return null;
        }
        Optional<AuditAnchor.Anchor> a = anchor.read();
        if (a.isEmpty()) {
            a = AuditVerifier.lastOwnCheckpoint(store.readAll(), signer.trustedKeys(), signer.keyId());
            if (a.isPresent()) {
                // The chain has own checkpoints but the file is gone: the anchor volume was lost (or
                // removed). Taking the chain's word for it would silently drop the protection.
                if (!anchor.mayRecoverFromChain()) {
                    return "anchor file " + anchor.file() + " is missing although the chain holds own checkpoints"
                            + " up to seq " + a.get().seq() + " (anchor volume lost?). Check the chain against your"
                            + " last export, then start once with KSS_AUDIT_ANCHOR_INIT=true (docs/deployment.md 3.5a)";
                }
                log.error("audit anchor {} missing; re-anchoring at the last own checkpoint in the chain, seq {}."
                        + " A rollback made together with removing the anchor would go unnoticed", anchor.file(), a.get().seq());
            }
        }
        if (a.isEmpty()) {
            return null;
        }
        List<AuditEntry> tail = store.readAfter(a.get().seq() - 1);
        return AuditVerifier.anchorProblem(tail, a.get(), head.seq());
    }

    private void failIfTampered() {
        String t = tampered.get();
        if (t != null) {
            throw new AuditTamperedException(t);
        }
    }

    /** Non-null once a checkpoint found the chain rewritten or truncated; then appends fail. */
    public String tampered() {
        return tampered.get();
    }

    public AuditAnchor anchor() {
        return anchor;
    }

    public AuditSigner signer() {
        return signer;
    }

    public int checkpointEvery() {
        return checkpointEvery;
    }

    private AuditEntry build(Optional<AuditEntry> head, AuditRecord r) {
        long seq = head.map(h -> h.seq() + 1).orElse(1L);
        byte[] prev = head.map(AuditEntry::entryHash).orElse(GENESIS);
        Instant ts = clock.instant().truncatedTo(ChronoUnit.MICROS);
        byte[] canonical = Canonical.bytes(canonicalNode(seq, ts, r));
        byte[] hash = Canonical.sha256(ByteBuffer.allocate(prev.length + canonical.length).put(prev).put(canonical).array());
        return new AuditEntry(seq, r.kind().name(), r.requestId(), ts, r.agentId(), r.upstream(), r.method(),
                r.toolName(), r.verdict(), r.stage(), r.ruleId(), r.reason(), r.traceId(), canonical, prev, hash);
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
