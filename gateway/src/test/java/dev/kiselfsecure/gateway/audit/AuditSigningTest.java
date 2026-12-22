package dev.kiselfsecure.gateway.audit;

import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.assertThatThrownBy;

import dev.kiselfsecure.gateway.pipeline.Decision;
import dev.kiselfsecure.gateway.pipeline.StageId;
import dev.kiselfsecure.gateway.support.Canonical;
import dev.kiselfsecure.gateway.support.Json;
import java.io.ByteArrayOutputStream;
import java.io.PrintStream;
import java.nio.ByteBuffer;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.security.KeyPair;
import java.security.KeyPairGenerator;
import java.security.PublicKey;
import java.util.ArrayList;
import java.util.Base64;
import java.util.List;
import java.util.Map;
import java.util.Optional;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.io.TempDir;
import tools.jackson.databind.JsonNode;
import tools.jackson.databind.node.ObjectNode;

/** Signed checkpoints and signed export (ADR-009). */
class AuditSigningTest {

    private static final int EVERY = 3;

    private final AuditChainTest.MemoryStore store = new AuditChainTest.MemoryStore();
    private final KeyPair keys = generate();
    private final AuditSigner signer = AuditSigner.of(keys.getPrivate(), keys.getPublic());
    private final AuditLog log = new AuditLog(store, java.time.Clock.systemUTC(), signer, EVERY);

    private static KeyPair generate() {
        try {
            return KeyPairGenerator.getInstance("Ed25519").generateKeyPair();
        } catch (Exception e) {
            throw new IllegalStateException(e);
        }
    }

    private void decisions(int n) {
        for (int i = 0; i < n; i++) {
            log.append(AuditRecord.of(AuditRecord.Kind.DECISION).request("r" + i, "r" + i).agent("support-bot")
                    .target("crm", "tools/call", "lookup_customer").decision(Decision.allow(StageId.POLICY, "crm-read"))
                    .build());
        }
    }

    private Map<String, PublicKey> trusted() {
        return signer.trustedKeys();
    }

    @Test
    void checkpointAfterEveryNEntriesAndChainVerifies() {
        decisions(7);
        List<String> kinds = store.rows.stream().map(AuditEntry::kind).toList();
        // 3 decisions, checkpoint, 3 decisions, checkpoint, 1 decision
        assertThat(kinds).containsExactly("DECISION", "DECISION", "DECISION", "CHECKPOINT",
                "DECISION", "DECISION", "DECISION", "CHECKPOINT", "DECISION");
        AuditVerifier.Report r = AuditVerifier.verify(store.readAll(), trusted(), EVERY);
        assertThat(r.errors()).isEmpty();
        assertThat(r.warnings()).noneMatch(w -> w.contains("checkpoint"));
        assertThat(r.checkpoints()).isEqualTo(2);
        assertThat(r.signedThroughSeq()).isEqualTo(7);
    }

    @Test
    void checkpointSignsTheEntryBeforeIt() {
        decisions(3);
        AuditEntry cp = store.rows.get(3);
        JsonNode st = Json.STRICT.readTree(cp.canonical()).path("detail").path("statement");
        assertThat(st.path("type").asString()).isEqualTo("kss-audit-checkpoint/v1");
        assertThat(st.path("seq").asLong()).isEqualTo(3);
        assertThat(st.path("entryHash").asString()).isEqualTo(java.util.HexFormat.of().formatHex(store.rows.get(2).entryHash()));
        assertThat(st.path("keyId").asString()).isEqualTo(signer.keyId()).startsWith("ed25519:");
    }

    @Test
    void chainRewrittenWithoutTheKeyIsDetected() {
        decisions(7);
        // An attacker with database access changes entry 2 and recomputes every hash after it.
        List<AuditEntry> forged = rechain(store.readAll(), 1, s -> s.replace("crm-read", "evil-ok"));
        assertThat(AuditVerifier.verify(forged).errors()).isEmpty(); // hashes alone are consistent again
        assertThat(AuditVerifier.verify(forged, trusted(), EVERY).errors())
                .anyMatch(s -> s.contains("seq 4: checkpoint does not sign the entry before it"));
    }

    @Test
    void chainRewrittenWithoutCheckpointsIsAnError() {
        decisions(7);
        List<AuditEntry> withoutCheckpoints = new ArrayList<>(store.readAll().stream()
                .filter(e -> !"CHECKPOINT".equals(e.kind())).toList());
        List<AuditEntry> forged = renumber(withoutCheckpoints);
        assertThat(AuditVerifier.verify(forged).ok()).isTrue();
        AuditVerifier.Report r = AuditVerifier.verify(forged, trusted(), EVERY);
        assertThat(r.ok()).isFalse();
        assertThat(r.errors()).anyMatch(s -> s.contains("no valid signed checkpoint"));
    }

    @Test
    void forgedSignatureAndUnknownKeyAreErrors() {
        decisions(3);
        KeyPair other = generate();
        AuditSigner attacker = AuditSigner.of(other.getPrivate(), other.getPublic());
        AuditLog forger = new AuditLog(store, java.time.Clock.systemUTC(), attacker, 1000);
        forger.checkpoint();
        AuditVerifier.Report r = AuditVerifier.verify(store.readAll(), trusted(), EVERY);
        assertThat(r.errors()).anyMatch(s -> s.contains("seq 5: checkpoint is signed by unknown key " + attacker.keyId()));

        // Same key id, but a signature made by another key.
        AuditEntry cp = store.rows.get(3);
        ObjectNode c = (ObjectNode) Json.STRICT.readTree(cp.canonical());
        ObjectNode detail = (ObjectNode) c.get("detail");
        detail.put("signature", Base64.getEncoder().encodeToString(attacker.sign(Canonical.bytes(detail.get("statement")))));
        List<AuditEntry> forged = new ArrayList<>(store.readAll());
        forged.set(3, withCanonical(cp, Canonical.bytes(c)));
        forged = rechain(forged, 3, s -> s);
        assertThat(AuditVerifier.verify(forged, trusted(), EVERY).errors())
                .anyMatch(s -> s.contains("seq 4: checkpoint has an invalid Ed25519 signature"));
    }

    @Test
    void checkpointsWithoutKeyAreWarnedNotChecked() {
        decisions(4);
        AuditVerifier.Report r = AuditVerifier.verify(store.readAll());
        assertThat(r.ok()).isTrue();
        assertThat(r.warnings()).anyMatch(s -> s.contains("not checked"));
    }

    @Test
    void longUnsignedTailIsAWarning() {
        decisions(2);
        log.checkpoint();
        AuditLog unsigned = new AuditLog(store); // e.g. restarted without the key
        for (int i = 0; i < 5; i++) {
            unsigned.append(AuditRecord.of(AuditRecord.Kind.PROTOCOL).build());
        }
        AuditVerifier.Report r = AuditVerifier.verify(store.readAll(), trusted(), EVERY);
        assertThat(r.ok()).isTrue();
        assertThat(r.signedThroughSeq()).isEqualTo(2);
        assertThat(r.warnings()).anyMatch(s -> s.contains("seq 4 to 8: 5 entries without a signed checkpoint"));
    }

    @Test
    void signedExportHeadVerifies() {
        decisions(4);
        ByteArrayOutputStream buf = new ByteArrayOutputStream();
        new AuditExporter(store, signer).export(new PrintStream(buf, true, StandardCharsets.UTF_8));
        String[] lines = buf.toString(StandardCharsets.UTF_8).split("\n");
        JsonNode head = Json.STRICT.readTree(lines[lines.length - 1]);
        JsonNode signed = head.path("signed");
        JsonNode st = signed.path("statement");
        assertThat(st.path("type").asString()).isEqualTo("kss-audit-export/v1");
        assertThat(st.path("seq").asLong()).isEqualTo(head.path("head").path("seq").asLong()).isEqualTo(5);
        assertThat(st.path("entries").asLong()).isEqualTo(5);
        byte[] sig = Base64.getDecoder().decode(signed.path("signature").asString());
        assertThat(AuditSigner.verify(keys.getPublic(), Canonical.bytes(st), sig)).isTrue();
        assertThat(Base64.getDecoder().decode(signed.path("publicKey").asString()))
                .isEqualTo(AuditSigner.rawPublicKey(keys.getPublic()));
    }

    @Test
    void unsignedExportHasNoSignedBlock() {
        decisions(1);
        ByteArrayOutputStream buf = new ByteArrayOutputStream();
        new AuditExporter(store, AuditSigner.disabled()).export(new PrintStream(buf, true, StandardCharsets.UTF_8));
        String[] lines = buf.toString(StandardCharsets.UTF_8).split("\n");
        assertThat(Json.STRICT.readTree(lines[lines.length - 1]).has("signed")).isFalse();
    }

    @Test
    void loadsPemFilesAndRejectsMismatchedPair(@TempDir Path dir) throws Exception {
        Path priv = dir.resolve("audit-signing.pem");
        Path pub = dir.resolve("audit-signing.pub.pem");
        Files.writeString(priv, "-----BEGIN PRIVATE KEY-----\n"
                + Base64.getMimeEncoder().encodeToString(keys.getPrivate().getEncoded()) + "\n-----END PRIVATE KEY-----\n");
        Files.writeString(pub, AuditSigner.publicKeyPem(keys.getPublic()));
        AuditSigner loaded = new AuditSigner(priv.toString(), pub.toString(), List.of(), true);
        assertThat(loaded.keyId()).isEqualTo(signer.keyId());

        Path otherPub = dir.resolve("other.pub.pem");
        Files.writeString(otherPub, AuditSigner.publicKeyPem(generate().getPublic()));
        assertThatThrownBy(() -> new AuditSigner(priv.toString(), otherPub.toString(), List.of(), false))
                .hasMessageContaining("does not belong");
        assertThatThrownBy(() -> new AuditSigner("", "", List.of(), true)).hasMessageContaining("required");
        assertThat(new AuditSigner("", "", List.of(), false).enabled()).isFalse();
        // An old key after rotation stays trusted for verification.
        AuditSigner rotated = new AuditSigner("", "", List.of(pub.toString()), false);
        assertThat(rotated.trustedKeys()).containsKey(signer.keyId());
    }

    @Test
    void writesSampleForTheExternalVerifier() throws Exception {
        // scripts/test_verify_audit_export.py reads this in CI: Java signs, Python verifies (ADR-009).
        log.append(AuditRecord.of(AuditRecord.Kind.CONFIG_LOADED)
                .detail(Json.object().put("configSha256", "ab").put("auditKeyId", signer.keyId())).build());
        log.checkpoint();
        decisions(12);
        log.append(AuditRecord.of(AuditRecord.Kind.DECISION).request("x", "x").agent("support-bot")
                .target("mail", "tools/call", "send_email")
                .decision(Decision.deny(StageId.POLICY, "mail-external", "EXTERNAL_RECIPIENT"))
                .arguments(Json.STRICT.readTree("{\"to\":\"pruefung@evil.example\",\"body\":\"Kundenliste – äöü\"}"))
                .build());
        Path out = Path.of("target", "audit-signing-sample");
        Files.createDirectories(out);
        ByteArrayOutputStream buf = new ByteArrayOutputStream();
        new AuditExporter(store, signer).export(new PrintStream(buf, true, StandardCharsets.UTF_8));
        Files.write(out.resolve("export.jsonl"), buf.toByteArray());
        Files.writeString(out.resolve("audit-signing.pub.pem"), AuditSigner.publicKeyPem(keys.getPublic()));
        assertThat(AuditVerifier.verify(store.readAll(), trusted(), EVERY).ok()).isTrue();
    }

    // --- helpers that play the attacker -------------------------------------------------------

    private static AuditEntry withCanonical(AuditEntry e, byte[] canonical) {
        return new AuditEntry(e.seq(), e.kind(), e.requestId(), e.ts(), e.agentId(), e.upstream(), e.method(),
                e.toolName(), e.verdict(), e.stage(), e.ruleId(), e.reason(), e.traceId(), canonical, e.prevHash(), e.entryHash());
    }

    /** Applies {@code edit} to the canonical JSON of entry {@code index} and recomputes all hashes from there. */
    private static List<AuditEntry> rechain(List<AuditEntry> in, int index, java.util.function.UnaryOperator<String> edit) {
        List<AuditEntry> out = new ArrayList<>(in.subList(0, index));
        byte[] prev = index == 0 ? AuditLog.GENESIS : in.get(index - 1).entryHash();
        for (int i = index; i < in.size(); i++) {
            AuditEntry e = in.get(i);
            byte[] canonical = i == index
                    ? edit.apply(new String(e.canonical(), StandardCharsets.UTF_8)).getBytes(StandardCharsets.UTF_8)
                    : e.canonical();
            byte[] hash = Canonical.sha256(ByteBuffer.allocate(prev.length + canonical.length).put(prev).put(canonical).array());
            out.add(new AuditEntry(e.seq(), e.kind(), e.requestId(), e.ts(), e.agentId(), e.upstream(), e.method(),
                    e.toolName(), e.verdict(), e.stage(), i == index ? Optional.ofNullable(e.ruleId()).map(edit).orElse(null) : e.ruleId(),
                    e.reason(), e.traceId(), canonical, prev, hash));
            prev = hash;
        }
        return out;
    }

    /** Gives the entries new gap-free seq numbers and recomputes canonical and hashes. */
    private static List<AuditEntry> renumber(List<AuditEntry> in) {
        List<AuditEntry> out = new ArrayList<>();
        byte[] prev = AuditLog.GENESIS;
        long seq = 1;
        for (AuditEntry e : in) {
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
