package dev.kiselfsecure.gateway.audit;

import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.assertThatThrownBy;

import dev.kiselfsecure.gateway.pipeline.Decision;
import dev.kiselfsecure.gateway.pipeline.StageId;
import dev.kiselfsecure.gateway.support.Canonical;
import dev.kiselfsecure.gateway.support.Json;
import java.nio.ByteBuffer;
import java.nio.file.Files;
import java.nio.file.Path;
import java.security.KeyPair;
import java.security.KeyPairGenerator;
import java.time.Clock;
import java.time.Instant;
import java.time.temporal.ChronoUnit;
import java.util.ArrayList;
import java.util.List;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.io.TempDir;
import tools.jackson.databind.node.ObjectNode;

/**
 * The attacks from the review of PR 21 (K1): someone with database access only rolls the chain back to
 * an older checkpoint and writes a new tail (A), or just truncates it (B). The anchor outside the
 * database must stop the gateway from signing the result, and verify must report it.
 */
class AuditAnchorTest {

    private static final int EVERY = 3;

    @TempDir
    Path dir;

    private final AuditChainTest.MemoryStore store = new AuditChainTest.MemoryStore();
    private final KeyPair keys = generate();
    private final AuditSigner signer = AuditSigner.of(keys.getPrivate(), keys.getPublic());

    private static KeyPair generate() {
        try {
            return KeyPairGenerator.getInstance("Ed25519").generateKeyPair();
        } catch (Exception e) {
            throw new IllegalStateException(e);
        }
    }

    private AuditAnchor anchor() {
        return new AuditAnchor(dir.resolve("audit-anchor"));
    }

    private AuditLog gateway() {
        return new AuditLog(store, Clock.systemUTC(), signer, anchor(), EVERY);
    }

    /** What StartupAudit does: CONFIG_LOADED with the key id, then a checkpoint. */
    private static void start(AuditLog log) {
        log.append(AuditRecord.of(AuditRecord.Kind.CONFIG_LOADED)
                .detail(Json.object().put("configSha256", "ab").put("auditKeyId", log.signer().keyId())).build());
        log.checkpoint();
    }

    private static void decisions(AuditLog log, int n) {
        for (int i = 0; i < n; i++) {
            log.append(AuditRecord.of(AuditRecord.Kind.DECISION).request("r" + i, "r" + i).agent("support-bot")
                    .target("crm", "tools/call", "lookup_customer").decision(Decision.allow(StageId.POLICY, "crm-read"))
                    .build());
        }
    }

    /** The attacker keeps rows up to {@code keep}, then appends a forged entry with correct hashes. */
    private void rollBackAndForge(long keep) {
        store.rows.removeIf(e -> e.seq() > keep);
        AuditEntry head = store.rows.getLast();
        ObjectNode c = Json.object();
        c.put("seq", head.seq() + 1);
        c.put("kind", "DECISION");
        c.put("ts", Instant.now().truncatedTo(ChronoUnit.MICROS).toString());
        c.put("verdict", "ALLOW");
        byte[] canonical = Canonical.bytes(c);
        byte[] hash = Canonical.sha256(ByteBuffer.allocate(32 + canonical.length).put(head.entryHash()).put(canonical).array());
        store.rows.add(new AuditEntry(head.seq() + 1, "DECISION", null, Instant.parse(c.get("ts").asString()), null,
                null, null, null, "ALLOW", null, null, null, null, canonical, head.entryHash(), hash));
    }

    @Test
    void anchorFollowsTheLastCheckpoint() {
        AuditLog log = gateway();
        start(log);
        decisions(log, 4);
        AuditAnchor.Anchor a = anchor().read().orElseThrow();
        AuditEntry lastCp = store.rows.stream().filter(e -> "CHECKPOINT".equals(e.kind())).toList().getLast();
        assertThat(a.seq()).isEqualTo(lastCp.seq());
        assertThat(a.entryHash()).isEqualTo(lastCp.entryHash());
        assertThat(log.tampered()).isNull();
        AuditVerifier.Report r = AuditVerifier.verify(store.readAll(), signer.trustedKeys(), EVERY, anchor().read());
        assertThat(r.errors()).isEmpty();
    }

    @Test
    void attackA_rollBackRewriteAndRestart_isNotSigned() {
        AuditLog log = gateway();
        start(log);
        decisions(log, 10);
        long firstCheckpoint = store.rows.stream().filter(e -> "CHECKPOINT".equals(e.kind())).findFirst().orElseThrow().seq();
        rollBackAndForge(firstCheckpoint);
        int rowsBefore = store.rows.size();

        AuditLog restarted = gateway();
        assertThatThrownBy(() -> start(restarted)).isInstanceOf(AuditTamperedException.class)
                .hasMessageContaining("no longer in the chain");
        // CONFIG_LOADED was written, but nothing was signed over the forged head.
        assertThat(store.rows).hasSize(rowsBefore + 1);
        assertThat(store.rows.getLast().kind()).isEqualTo("CONFIG_LOADED");
        assertThat(restarted.tampered()).isNotNull();
        assertThat(new AuditHealthIndicator(restarted).health().getStatus().getCode()).isEqualTo("DOWN");
        // From now on every append fails, so the dispatcher denies every call (fail closed).
        assertThatThrownBy(() -> decisions(restarted, 1)).isInstanceOf(AuditTamperedException.class);

        AuditVerifier.Report r = AuditVerifier.verify(store.readAll(), signer.trustedKeys(), EVERY, anchor().read());
        assertThat(r.errors()).anyMatch(s -> s.contains("chain ends before seq"));
    }

    @Test
    void attackB_truncateToAnOlderCheckpoint_isDetectedAtTheNextCheckpoint() {
        AuditLog log = gateway();
        start(log);
        decisions(log, 10);
        List<AuditEntry> cps = store.rows.stream().filter(e -> "CHECKPOINT".equals(e.kind())).toList();
        long older = cps.get(cps.size() - 2).seq();
        store.rows.removeIf(e -> e.seq() > older); // attacker truncates; gateway keeps running

        // Writing goes on until the next checkpoint, which refuses to sign; after that appends fail.
        assertThatThrownBy(() -> decisions(log, EVERY + 1)).isInstanceOf(AuditTamperedException.class);
        assertThat(log.tampered()).contains("no longer in the chain");
        assertThatThrownBy(() -> decisions(log, 1)).isInstanceOf(AuditTamperedException.class);
        assertThat(AuditVerifier.verify(store.readAll(), signer.trustedKeys(), EVERY, anchor().read()).ok()).isFalse();
    }

    @Test
    void editAfterTheAnchorIsDetected() {
        AuditLog log = gateway();
        start(log);
        decisions(log, 1);
        AuditEntry e = store.rows.getLast();
        byte[] changed = new String(e.canonical()).replace("crm-read", "evil-ok").getBytes();
        store.rows.set(store.rows.size() - 1, new AuditEntry(e.seq(), e.kind(), e.requestId(), e.ts(), e.agentId(),
                e.upstream(), e.method(), e.toolName(), e.verdict(), e.stage(), "evil-ok", e.reason(), e.traceId(),
                changed, e.prevHash(), e.entryHash()));
        assertThatThrownBy(log::checkpoint).isInstanceOf(AuditTamperedException.class)
                .hasMessageContaining("chain broken at seq " + e.seq());
    }

    @Test
    void missingAnchorFileStartsFromTheLastOwnCheckpoint() throws Exception {
        AuditLog log = gateway();
        start(log);
        decisions(log, 7);
        long lastCp = anchor().read().orElseThrow().seq();
        Files.delete(dir.resolve("audit-anchor"));
        // Rolling back past the last own checkpoint is still caught: it is searched in the chain itself.
        rollBackAndForge(lastCp);
        assertThat(gateway().checkpoint()).isPresent(); // the forged tail is after the last checkpoint: unseen
        // ...which is why the anchor volume must persist (docs/deployment.md 3.5a). Now with the anchor
        // back in place, rolling back behind it is refused:
        long newest = anchor().read().orElseThrow().seq();
        rollBackAndForge(lastCp);
        assertThat(newest).isGreaterThan(lastCp);
        assertThatThrownBy(() -> gateway().checkpoint()).isInstanceOf(AuditTamperedException.class);
    }

    @Test
    void lostAnchorVolumeStopsProductionUntilAnchorInit() throws Exception {
        start(gateway());
        decisions(gateway(), 7);
        Files.delete(dir.resolve("audit-anchor"));
        AuditAnchor prod = new AuditAnchor(dir.resolve("audit-anchor"), true, false);
        AuditLog log = new AuditLog(store, Clock.systemUTC(), signer, prod, EVERY);
        assertThatThrownBy(log::checkpoint).isInstanceOf(AuditTamperedException.class)
                .hasMessageContaining("anchor volume lost").hasMessageContaining("KSS_AUDIT_ANCHOR_INIT");
        assertThat(log.tampered()).isNotNull();
        assertThat(Files.exists(dir.resolve("audit-anchor"))).isFalse();

        AuditAnchor init = new AuditAnchor(dir.resolve("audit-anchor"), true, true);
        AuditLog again = new AuditLog(store, Clock.systemUTC(), signer, init, EVERY);
        assertThat(again.checkpoint()).isPresent();
        assertThat(anchor().read()).isPresent();
    }

    @Test
    void firstStartInProductionNeedsNoAnchorInit() {
        AuditAnchor prod = new AuditAnchor(dir.resolve("audit-anchor"), true, false);
        AuditLog log = new AuditLog(store, Clock.systemUTC(), signer, prod, EVERY);
        start(log);
        assertThat(log.tampered()).isNull();
        assertThat(prod.read()).isPresent();
    }

    @Test
    void anchorNeverMovesBack() {
        AuditAnchor a = anchor();
        a.write(new AuditAnchor.Anchor(10, new byte[32]));
        a.write(new AuditAnchor.Anchor(7, new byte[32]));
        assertThat(a.read().orElseThrow().seq()).isEqualTo(10);
        a.write(new AuditAnchor.Anchor(11, new byte[32]));
        assertThat(a.read().orElseThrow().seq()).isEqualTo(11);
    }

    @Test
    void unreadableAnchorIsAnErrorNotASkip() throws Exception {
        Files.writeString(dir.resolve("audit-anchor"), "not json");
        AuditLog log = gateway();
        log.append(AuditRecord.of(AuditRecord.Kind.PROTOCOL).build());
        assertThatThrownBy(log::checkpoint).hasMessageContaining("cannot be read");
    }

    @Test
    void productionNeedsAnAnchorFile() {
        assertThatThrownBy(() -> new AuditAnchor("", true, false)).hasMessageContaining("kss.audit.anchor-file");
        assertThat(new AuditAnchor("", false, false).enabled()).isFalse();
    }

    @Test
    void withoutAnchorDeletedLaterCheckpointsAreAnErrorAfterAKeyedStart() {
        AuditLog log = new AuditLog(store, Clock.systemUTC(), signer, EVERY);
        start(log);
        decisions(log, 12);
        // Attacker deletes every checkpoint after the start checkpoint and re-chains the rest.
        long startCp = store.rows.stream().filter(e -> "CHECKPOINT".equals(e.kind())).findFirst().orElseThrow().seq();
        List<AuditEntry> kept = new ArrayList<>();
        for (AuditEntry e : store.rows) {
            if (e.seq() <= startCp || !"CHECKPOINT".equals(e.kind())) {
                kept.add(e);
            }
        }
        List<AuditEntry> forged = renumberFrom(kept, (int) startCp);
        AuditVerifier.Report r = AuditVerifier.verify(forged, signer.trustedKeys(), EVERY);
        assertThat(r.errors()).anyMatch(s -> s.contains("after a start with a signing key"));
    }

    @Test
    void longRunAfterAStartWithoutKeyStaysAWarning() {
        AuditLog signed = new AuditLog(store, Clock.systemUTC(), signer, EVERY);
        start(signed);
        AuditLog unsigned = new AuditLog(store);
        unsigned.append(AuditRecord.of(AuditRecord.Kind.CONFIG_LOADED).detail(Json.object().put("configSha256", "ab")).build());
        decisions(unsigned, 10);
        AuditVerifier.Report r = AuditVerifier.verify(store.readAll(), signer.trustedKeys(), EVERY);
        assertThat(r.ok()).isTrue();
        assertThat(r.warnings()).anyMatch(s -> s.contains("without a signed checkpoint"));
    }

    @Test
    void keyIdIsTheFullFingerprint() {
        assertThat(signer.keyId()).matches("ed25519:[0-9a-f]{64}");
    }

    /** Renumbers entries from index {@code from} on and recomputes hashes, like an attacker would. */
    private static List<AuditEntry> renumberFrom(List<AuditEntry> in, int from) {
        List<AuditEntry> out = new ArrayList<>(in.subList(0, from));
        byte[] prev = out.getLast().entryHash();
        long seq = from + 1;
        for (AuditEntry e : in.subList(from, in.size())) {
            ObjectNode c = (ObjectNode) Json.STRICT.readTree(e.canonical());
            c.put("seq", seq);
            byte[] canonical = Canonical.bytes(c);
            byte[] hash = Canonical.sha256(ByteBuffer.allocate(prev.length + canonical.length).put(prev).put(canonical).array());
            out.add(new AuditEntry(seq, e.kind(), e.requestId(), e.ts(), e.agentId(), e.upstream(), e.method(),
                    e.toolName(), e.verdict(), e.stage(), e.ruleId(), e.reason(), e.traceId(), canonical, prev, hash));
            prev = hash;
            seq++;
        }
        return out;
    }
}
