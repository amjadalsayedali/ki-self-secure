package dev.kiselfsecure.gateway.pinning;

import dev.kiselfsecure.gateway.support.ConfigFiles;
import dev.kiselfsecure.gateway.support.InvalidConfigException;
import java.util.HashMap;
import java.util.Map;
import java.util.HashSet;
import java.util.Set;
import java.util.concurrent.ConcurrentHashMap;
import org.springframework.beans.factory.annotation.Value;
import org.springframework.core.env.Environment;
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.stereotype.Component;
import tools.jackson.databind.JsonNode;

/**
 * Pins from {@code pins.yaml} (ADR-003). With trust on first use (profile {@code dev} only) a tool
 * without a pin is pinned in memory on first sight, unless its text looks suspicious.
 */
@Component
public class PinStore {

    public enum Status { OK, MISSING, MISMATCH, SUSPICIOUS }

    private final Map<String, String> pins;
    private final Map<String, String> firstUse = new ConcurrentHashMap<>();
    private final boolean trustOnFirstUse;
    private final ToolDescriptionScanner scanner;

    @Autowired
    public PinStore(ConfigFiles config, ToolDescriptionScanner scanner, Environment env,
                    @Value("${kss.pinning.trust-on-first-use:false}") boolean trustOnFirstUse) {
        this(load(config.readYaml("pins.yaml")), scanner, trustOnFirstUse);
        if (trustOnFirstUse && env.matchesProfiles("prod")) {
            throw new InvalidConfigException("kss.pinning.trust-on-first-use must never be enabled in profile prod (ADR-003)");
        }
    }

    /** Pins as given (tests and tools); keys are {@code <upstream>/<tool>}. */
    public PinStore(Map<String, String> pins, ToolDescriptionScanner scanner, boolean trustOnFirstUse) {
        this.pins = Map.copyOf(pins);
        this.scanner = scanner;
        this.trustOnFirstUse = trustOnFirstUse;
    }

    public Status check(String upstream, JsonNode tool, String fingerprint) {
        String key = upstream + "/" + tool.path("name").asString();
        String pinned = pins.get(key);
        if (pinned == null && trustOnFirstUse) {
            pinned = firstUse.get(key);
            if (pinned == null) {
                if (scanner.isSuspicious(tool)) {
                    return Status.SUSPICIOUS;
                }
                pinned = firstUse.computeIfAbsent(key, k -> fingerprint);
            }
        }
        if (pinned == null) {
            return Status.MISSING;
        }
        return pinned.equals(fingerprint) ? Status.OK : Status.MISMATCH;
    }

    public boolean isPinned(String upstream, String tool) {
        String key = upstream + "/" + tool;
        return pins.containsKey(key) || firstUse.containsKey(key);
    }

    /** Tool names of all pins in {@code pins.yaml}, the part after {@code <upstream>/}. */
    public Set<String> pinnedToolNames() {
        Set<String> names = new HashSet<>();
        pins.keySet().forEach(k -> names.add(k.substring(k.indexOf('/') + 1)));
        return names;
    }

    /** Test support: forget pins learned by trust on first use. */
    public void clearTrustOnFirstUse() {
        firstUse.clear();
    }

    static Map<String, String> load(JsonNode root) {
        ConfigFiles.requireKeys(root, "pins.yaml", Set.of("pins"));
        JsonNode node = root.path("pins");
        if (!node.isObject()) {
            throw new InvalidConfigException("pins.yaml: 'pins' must be a mapping");
        }
        Map<String, String> result = new HashMap<>();
        for (Map.Entry<String, JsonNode> e : node.properties()) {
            String fp = e.getValue().asString("");
            if (!e.getKey().matches("[a-z0-9-]+/[^/]+") || !fp.matches("sha256:[0-9a-f]{64}")) {
                throw new InvalidConfigException("pins.yaml: invalid entry '" + e.getKey() + "'");
            }
            result.put(e.getKey(), fp);
        }
        return result;
    }
}
