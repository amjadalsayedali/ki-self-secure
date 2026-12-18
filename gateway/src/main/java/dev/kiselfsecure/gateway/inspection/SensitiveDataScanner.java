package dev.kiselfsecure.gateway.inspection;

import java.util.List;
import java.util.Map;
import java.util.Optional;
import org.springframework.stereotype.Component;
import tools.jackson.databind.JsonNode;

/**
 * Walks every string (keys and values) of a JSON tree and reports the first detector that fires.
 * Base64-encoded text is decoded and checked as well (ATK-007).
 */
@Component
public class SensitiveDataScanner {

    private final List<Detector> detectors = List.of(new SecretDetector(), new IbanDetector());

    /** @return reason code ({@code SECRET_DETECTED} before {@code PII_DETECTED}) or empty */
    public Optional<String> scan(JsonNode node) {
        for (Detector d : detectors) {
            if (anyString(node, d)) {
                return Optional.of(d.reason());
            }
        }
        return Optional.empty();
    }

    private static boolean anyString(JsonNode node, Detector d) {
        if (node == null) {
            return false;
        }
        if (node.isString()) {
            return EncodedText.contains(d, node.stringValue(), 0);
        }
        if (node.isObject()) {
            for (Map.Entry<String, JsonNode> e : node.properties()) {
                if (EncodedText.contains(d, e.getKey(), 0) || anyString(e.getValue(), d)) {
                    return true;
                }
            }
        }
        if (node.isArray()) {
            for (JsonNode child : node.values()) {
                if (anyString(child, d)) {
                    return true;
                }
            }
        }
        return false;
    }
}
