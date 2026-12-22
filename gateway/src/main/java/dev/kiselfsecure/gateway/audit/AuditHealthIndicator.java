package dev.kiselfsecure.gateway.audit;

import org.springframework.boot.health.contributor.Health;
import org.springframework.boot.health.contributor.HealthIndicator;
import org.springframework.stereotype.Component;

/** DOWN once the audit chain was found rewritten or truncated (ADR-009); Docker then marks the container unhealthy. */
@Component("auditChain")
public class AuditHealthIndicator implements HealthIndicator {

    private final AuditLog log;

    public AuditHealthIndicator(AuditLog log) {
        this.log = log;
    }

    @Override
    public Health health() {
        String t = log.tampered();
        if (t != null) {
            return Health.down().withDetail("reason", "audit chain does not match its anchor").build();
        }
        return Health.up().withDetail("anchor", log.anchor().enabled()).withDetail("signing", log.signer().enabled()).build();
    }
}
