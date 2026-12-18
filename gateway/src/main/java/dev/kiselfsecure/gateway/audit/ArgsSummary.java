package dev.kiselfsecure.gateway.audit;

import dev.kiselfsecure.gateway.support.Canonical;
import dev.kiselfsecure.gateway.support.Json;
import java.util.HexFormat;
import java.util.Map;
import tools.jackson.databind.JsonNode;
import tools.jackson.databind.node.ObjectNode;

/**
 * Describes arguments without their values: the audit log must not become a second copy of the
 * secrets it blocked. The SHA-256 over the canonical arguments still proves what was sent.
 */
final class ArgsSummary {

    private ArgsSummary() {}

    static ObjectNode of(JsonNode arguments) {
        ObjectNode summary = Json.object();
        if (arguments == null || !arguments.isObject()) {
            return summary;
        }
        for (Map.Entry<String, JsonNode> e : arguments.properties()) {
            ObjectNode info = summary.putObject(e.getKey());
            JsonNode v = e.getValue();
            info.put("type", v.getNodeType().name().toLowerCase());
            if (v.isString()) {
                info.put("length", v.stringValue().length());
            } else if (v.isArray() || v.isObject()) {
                info.put("size", v.size());
            }
        }
        return summary;
    }

    static String digest(JsonNode arguments) {
        JsonNode node = arguments == null ? Json.object() : arguments;
        return HexFormat.of().formatHex(Canonical.sha256(Canonical.bytes(node)));
    }
}
