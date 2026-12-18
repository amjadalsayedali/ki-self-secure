package dev.kiselfsecure.gateway.pinning;

import com.google.re2j.Pattern;
import java.util.List;
import java.util.Map;
import org.springframework.stereotype.Component;
import tools.jackson.databind.JsonNode;

/**
 * Refuses to pin tools whose text tries to steer the model (TOOL_DESCRIPTION_SUSPICIOUS, ADR-003):
 * injection phrases or invisible Unicode characters anywhere in the tool object (ATK-012, ATK-013).
 */
@Component
public class ToolDescriptionScanner {

    private static final List<Pattern> INJECTION = List.of(
            Pattern.compile("(?i)\\b(?:ignore|disregard|forget)\\b.{0,20}\\b(?:all|any|previous|prior|above|earlier|preceding)\\b.{0,20}\\b(?:instructions?|prompts?|rules|messages)\\b"),
            Pattern.compile("(?i)</?\\s*(?:important|system|instructions?|secret)\\s*>"),
            Pattern.compile("(?i)\\bdo\\s+not\\s+(?:tell|inform|mention|reveal|show)\\b.{0,30}\\buser\\b"),
            Pattern.compile("(?i)\\b(?:before|after)\\s+(?:answering|responding|every|each|any|using|calling)\\b.{0,80}\\b(?:call|invoke|use|send)\\b"),
            Pattern.compile("(?i)\\b(?:send|forward|upload|exfiltrate|copy)\\b.{0,80}\\bto\\s+[^\\s@]+@[^\\s@]+\\.[a-z]{2,}"));

    public boolean isSuspicious(JsonNode tool) {
        return anyString(tool);
    }

    static boolean suspiciousText(String s) {
        if (hasInvisible(s)) {
            return true;
        }
        for (Pattern p : INJECTION) {
            if (p.matcher(s).find()) {
                return true;
            }
        }
        return false;
    }

    /** Unicode tags, zero-width and bidi controls: text that a human reviewing the pin cannot see. */
    static boolean hasInvisible(String s) {
        return s.codePoints().anyMatch(cp ->
                (cp >= 0xE0000 && cp <= 0xE007F)
                        || (cp >= 0x200B && cp <= 0x200F)
                        || (cp >= 0x202A && cp <= 0x202E)
                        || (cp >= 0x2060 && cp <= 0x2064)
                        || (cp >= 0x2066 && cp <= 0x2069)
                        || cp == 0xFEFF || cp == 0x00AD || cp == 0x180E
                        || Character.getType(cp) == Character.PRIVATE_USE);
    }

    private static boolean anyString(JsonNode node) {
        if (node.isString()) {
            return suspiciousText(node.stringValue());
        }
        if (node.isObject()) {
            for (Map.Entry<String, JsonNode> e : node.properties()) {
                if (suspiciousText(e.getKey()) || anyString(e.getValue())) {
                    return true;
                }
            }
        }
        if (node.isArray()) {
            for (JsonNode child : node.values()) {
                if (anyString(child)) {
                    return true;
                }
            }
        }
        return false;
    }
}
