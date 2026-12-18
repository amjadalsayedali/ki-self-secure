package dev.kiselfsecure.gateway.pinning;

import dev.kiselfsecure.gateway.upstream.Upstream;
import dev.kiselfsecure.gateway.upstream.UpstreamRegistry;
import java.io.PrintStream;
import java.util.Map;
import java.util.Optional;
import java.util.TreeMap;
import org.springframework.stereotype.Component;

/**
 * {@code pin snapshot <upstream>} (ADR-003): prints the pins entries for the upstream's current tools.
 * Tools with suspicious text are left out and reported; a human reviews the diff in a pull request.
 */
@Component
public class PinSnapshot {

    private final UpstreamRegistry upstreams;
    private final ToolCatalog catalog;
    private final ToolDescriptionScanner scanner;

    public PinSnapshot(UpstreamRegistry upstreams, ToolCatalog catalog, ToolDescriptionScanner scanner) {
        this.upstreams = upstreams;
        this.catalog = catalog;
        this.scanner = scanner;
    }

    /** @return 0 if every tool was pinned, 2 if some were refused, 64 for an unknown upstream */
    public int run(String upstreamName, PrintStream out, PrintStream err) {
        Optional<Upstream> upstream = upstreams.find(upstreamName);
        if (upstream.isEmpty()) {
            err.println("unknown upstream: " + upstreamName);
            return 64;
        }
        ToolCatalog.Snapshot s = catalog.refresh(upstream.get());
        Map<String, String> lines = new TreeMap<>();
        int refused = 0;
        for (ToolCatalog.Entry e : s.tools().values()) {
            String key = upstreamName + "/" + e.tool().get("name").stringValue();
            if (scanner.isSuspicious(e.tool())) {
                err.println("REFUSED " + key + ": TOOL_DESCRIPTION_SUSPICIOUS");
                refused++;
            } else {
                lines.put(key, e.fingerprint());
            }
        }
        out.println("# pin snapshot " + upstreamName + " - review before merging into config/pins.yaml");
        lines.forEach((k, v) -> out.println("  " + k + ": " + v));
        return refused == 0 ? 0 : 2;
    }
}
