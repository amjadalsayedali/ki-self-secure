package dev.kiselfsecure.gateway.audit;

import dev.kiselfsecure.gateway.support.ConfigFiles;
import dev.kiselfsecure.gateway.support.Json;
import org.springframework.boot.context.event.ApplicationReadyEvent;
import org.springframework.boot.autoconfigure.condition.ConditionalOnProperty;
import org.springframework.context.event.EventListener;
import org.springframework.stereotype.Component;
import tools.jackson.databind.node.ObjectNode;

/** First entry after each start: SHA-256 of the loaded configuration (architektur.md §5.3). */
@Component
@ConditionalOnProperty(name = "kss.command-mode", havingValue = "false", matchIfMissing = true)
public class StartupAudit {

    private final AuditLog audit;
    private final ConfigFiles config;

    public StartupAudit(AuditLog audit, ConfigFiles config) {
        this.audit = audit;
        this.config = config;
    }

    @EventListener(ApplicationReadyEvent.class)
    public void configLoaded() {
        ObjectNode detail = Json.object();
        detail.put("configSha256", config.sha256());
        detail.put("configDir", config.dir().toString());
        // Throws if the database is unavailable: the gateway does not run without its audit log.
        if (audit.signer().enabled()) {
            detail.put("auditKeyId", audit.signer().keyId());
        }
        audit.append(AuditRecord.of(AuditRecord.Kind.CONFIG_LOADED).detail(detail).build());
        // Signs what the previous run left unsigned (ADR-009); a no-op without a key.
        audit.checkpoint();
    }
}
