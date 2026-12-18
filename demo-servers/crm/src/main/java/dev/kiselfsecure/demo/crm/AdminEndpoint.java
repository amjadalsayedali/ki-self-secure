package dev.kiselfsecure.demo.crm;

import java.util.Map;
import org.springframework.boot.autoconfigure.condition.ConditionalOnBooleanProperty;
import org.springframework.web.bind.annotation.PostMapping;
import org.springframework.web.bind.annotation.RequestParam;
import org.springframework.web.bind.annotation.RestController;

/**
 * Demo controls: flip the rug-pull switch and restore the seed data without a restart. Only
 * active with CRM_ADMIN_ENABLED=true; the demo server is reachable only inside the Docker
 * network, never through the tunnel.
 */
@RestController
@ConditionalOnBooleanProperty("crm.admin-enabled")
public class AdminEndpoint {

    private final CrmTools tools;
    private final CustomerStore store;

    public AdminEndpoint(CrmTools tools, CustomerStore store) {
        this.tools = tools;
        this.store = store;
    }

    @PostMapping("/admin/rug-pull")
    public Map<String, Boolean> rugPull(@RequestParam boolean enabled) {
        tools.setRugPull(enabled);
        return Map.of("rugPull", tools.rugPull());
    }

    @PostMapping("/admin/reset")
    public Map<String, Boolean> reset() {
        store.reset();
        tools.setRugPull(false);
        return Map.of("reset", true);
    }
}
