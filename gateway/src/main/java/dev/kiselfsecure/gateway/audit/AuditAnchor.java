package dev.kiselfsecure.gateway.audit;

import dev.kiselfsecure.gateway.support.Json;
import java.io.IOException;
import java.nio.charset.StandardCharsets;
import java.nio.file.AtomicMoveNotSupportedException;
import java.nio.file.Files;
import java.nio.file.Path;
import java.nio.file.StandardCopyOption;
import java.util.HexFormat;
import java.util.Optional;
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.beans.factory.annotation.Value;
import org.springframework.stereotype.Component;
import tools.jackson.databind.JsonNode;
import tools.jackson.databind.node.ObjectNode;

/**
 * The last own checkpoint, kept outside the database (ADR-009, review of PR 21, K1).
 *
 * <p>A checkpoint only protects entries while it stays in the chain. Someone with database access
 * alone could delete it with everything after it and write a new tail, which the gateway would then
 * sign. The anchor file holds {@code (seq, entryHash)} of the last checkpoint this gateway wrote; before
 * every new checkpoint the gateway checks that the chain still contains it and runs gap-free from
 * there to the head. The file lives on its own volume, so changing it needs access to the host.
 */
@Component
public class AuditAnchor {

    public record Anchor(long seq, byte[] entryHash) {
        public String entryHashHex() {
            return HexFormat.of().formatHex(entryHash);
        }
    }

    private final Path file;
    private final boolean strict;
    private final boolean init;

    @Autowired
    public AuditAnchor(@Value("${kss.audit.anchor-file:}") String file,
                       @Value("${kss.audit.signing.required:false}") boolean required,
                       @Value("${kss.audit.anchor-init:false}") boolean init) {
        this(file == null || file.isBlank() ? null : Path.of(file.strip()), required, init);
        if (this.file == null && required) {
            throw new IllegalStateException("kss.audit.signing.required is true, but kss.audit.anchor-file is not "
                    + "set: without an anchor outside the database the gateway could sign a rewritten chain (ADR-009)");
        }
    }

    public AuditAnchor(Path file) {
        this(file, false, false);
    }

    /**
     * @param strict production: a missing file while the chain already holds own checkpoints means the
     *               anchor volume was lost, and the gateway refuses to sign until {@code init} is set
     * @param init   {@code kss.audit.anchor-init}: for exactly one start, take the last own checkpoint
     *               in the chain as the new anchor
     */
    public AuditAnchor(Path file, boolean strict, boolean init) {
        this.file = file;
        this.strict = strict;
        this.init = init;
    }

    /** Whether a missing file may be replaced by the last own checkpoint found in the chain. */
    public boolean mayRecoverFromChain() {
        return !strict || init;
    }

    public static AuditAnchor none() {
        return new AuditAnchor((Path) null);
    }

    public boolean enabled() {
        return file != null;
    }

    public Path file() {
        return file;
    }

    public Optional<Anchor> read() {
        if (file == null || !Files.exists(file)) {
            return Optional.empty();
        }
        try {
            JsonNode n = Json.STRICT.readTree(Files.readString(file, StandardCharsets.US_ASCII));
            long seq = n.path("seq").asLong(-1);
            byte[] hash = HexFormat.of().parseHex(n.path("entryHash").asString(""));
            if (seq < 1 || hash.length != 32) {
                throw new IllegalStateException("audit anchor " + file + " is malformed");
            }
            return Optional.of(new Anchor(seq, hash));
        } catch (IOException | RuntimeException e) {
            // A file that exists but cannot be read is not "no anchor": that would let the check be skipped.
            throw new IllegalStateException("audit anchor " + file + " cannot be read: " + e.getMessage(), e);
        }
    }

    /**
     * Atomically replaces the file (write to a temp file, then rename). Never moves the anchor back:
     * of two checkpoints written close together, the older one may arrive here last.
     */
    public synchronized void write(Anchor a) {
        if (file == null) {
            return;
        }
        Optional<Anchor> current = read();
        if (current.isPresent() && current.get().seq() >= a.seq()) {
            return;
        }
        ObjectNode n = Json.object();
        n.put("seq", a.seq());
        n.put("entryHash", a.entryHashHex());
        try {
            Path dir = file.toAbsolutePath().getParent();
            Files.createDirectories(dir);
            Path tmp = Files.createTempFile(dir, ".audit-anchor", ".tmp");
            Files.writeString(tmp, n + "\n", StandardCharsets.US_ASCII);
            try {
                Files.move(tmp, file, StandardCopyOption.REPLACE_EXISTING, StandardCopyOption.ATOMIC_MOVE);
            } catch (AtomicMoveNotSupportedException e) {
                Files.move(tmp, file, StandardCopyOption.REPLACE_EXISTING);
            }
        } catch (IOException e) {
            throw new IllegalStateException("audit anchor " + file + " cannot be written: " + e.getMessage(), e);
        }
    }
}
