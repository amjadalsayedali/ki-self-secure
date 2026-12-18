package dev.kiselfsecure.gateway;

import dev.kiselfsecure.gateway.audit.AuditExporter;
import dev.kiselfsecure.gateway.audit.AuditVerifier;
import dev.kiselfsecure.gateway.pinning.PinSnapshot;
import java.io.PrintStream;
import java.util.List;
import org.springframework.boot.CommandLineRunner;
import org.springframework.boot.ExitCodeGenerator;
import org.springframework.stereotype.Component;

/** Operator commands: {@code audit verify}, {@code audit export}, {@code pin snapshot <upstream>}. */
@Component
public class GatewayCommands implements CommandLineRunner, ExitCodeGenerator {

    private final AuditVerifier verifier;
    private final AuditExporter exporter;
    private final PinSnapshot snapshot;
    private int exitCode;

    public GatewayCommands(AuditVerifier verifier, AuditExporter exporter, PinSnapshot snapshot) {
        this.verifier = verifier;
        this.exporter = exporter;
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
                return r.ok() ? 0 : 1;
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
                        + " (audit verify | audit export | pin snapshot <upstream>)");
                return 64;
            }
        }
    }

    @Override
    public int getExitCode() {
        return exitCode;
    }
}
