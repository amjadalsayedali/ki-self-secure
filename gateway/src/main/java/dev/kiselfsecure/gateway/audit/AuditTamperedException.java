package dev.kiselfsecure.gateway.audit;

/** The chain no longer contains the anchored checkpoint, or has a gap after it (ADR-009). */
public class AuditTamperedException extends IllegalStateException {

    private final String reason;

    public AuditTamperedException(String reason) {
        super("audit chain does not match the anchor outside the database: " + reason);
        this.reason = reason;
    }

    public String reason() {
        return reason;
    }
}
