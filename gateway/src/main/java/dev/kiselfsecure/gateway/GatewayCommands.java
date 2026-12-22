package dev.kiselfsecure.gateway;

import dev.kiselfsecure.gateway.audit.AuditExporter;
import dev.kiselfsecure.gateway.audit.AuditSigner;
import dev.kiselfsecure.gateway.audit.AuditVerifier;
import dev.kiselfsecure.gateway.pinning.PinSnapshot;
import java.io.PrintStream;
import java.util.List;
import org.springframework.boot.CommandLineRunner;
import org.springframework.boot.ExitCodeGenerator;
import org.springframework.stereotype.Component;

/**
 * Operator commands: {@code audit verify}, {@code audit export}, {@code audit public-key},
 * {@code pin snapshot <upstream>}.
 */
@Component
public class GatewayCommands implements CommandLineRunner, ExitCodeGenerator {

    private final AuditVerifier verifier;
    private final AuditExporter exporter;
    private final AuditSigner signer;
    private final PinSnapshot snapshot;
    private int exitCode;

    public GatewayCommands(AuditVerifier verifier, AuditExporter exporter, AuditSigner signer, PinSnapshot snapshot) {
        this.verifier = verifier;
        this.exporter = exporter;
        this.signer = signer;
        this.snapshot = snapshot;
    }

    static boolean isCommand(String first) {
        return "audit".equals(first) || "pin".equals(first);
    }

    @Override
    public void run(String... args) {
        if (args.length == 0 || !isCommand(args[0])) {
            return;
        }
        exitCode = execute(List.of(args), System.out, System.err);
    }

    int execute(List<String> args, PrintStream out, PrintStream err) {
        String cmd = String.join(" ", args.subList(0, Math.min(2, args.size())));
        switch (cmd) {
            case "audit verify" -> {
                AuditVerifier.Report r = verifier.verify();
                r.errors().forEach(e -> out.println("ERROR " + e));
                r.warnings().forEach(w -> out.println("WARN  " + w));
                out.printf("%s: %d entries, head seq %d, head hash %s%n", r.ok() ? "OK" : "FAILED",
                        r.entries(), r.headSeq(), r.headHash());
                if (!signer.trustedKeys().isEmpty()) {
                    out.printf("signed: %d valid checkpoints, signed through seq %d, %d entries after that, keys %s%n",
                            r.checkpoints(), r.signedThroughSeq(), r.headSeq() - r.signedThroughSeq(),
                            String.join(", ", signer.trustedKeys().keySet()));
                }
                if (r.anchor() != null) {
                    out.println("anchor: " + r.anchor());
                }
                return r.ok() ? 0 : 1;
            }
            case "audit public-key" -> {
                if (!signer.enabled()) {
                    err.println("no audit signing key configured (kss.audit.signing.*, docs/adr/ADR-009)");
                    return 1;
                }
                out.println("# key id " + signer.keyId());
                out.print(AuditSigner.publicKeyPem(signer.publicKey()));
                return 0;
            }
            case "audit export" -> {
                exporter.export(out);
                return 0;
            }
            case "pin snapshot" -> {
                if (args.size() != 3) {
                    err.println("usage: pin snapshot <upstream>");
                    return 64;
                }
                return snapshot.run(args.get(2), out, err);
            }
            default -> {
                err.println("unknown command: " + String.join(" ", args)
                        + " (audit verify | audit export | audit public-key | pin snapshot <upstream>)");
                return 64;
            }
        }
    }

    @Override
    public int getExitCode() {
        return exitCode;
    }
}
