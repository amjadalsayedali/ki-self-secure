package dev.kiselfsecure.gateway.inspection;

import java.util.ArrayList;
import java.util.Comparator;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import java.util.TreeMap;
import org.springframework.stereotype.Component;
import tools.jackson.databind.JsonNode;
import tools.jackson.databind.node.ArrayNode;
import tools.jackson.databind.node.ObjectNode;
import tools.jackson.databind.node.StringNode;

/**
 * S3 redaction (architektur.md §4.1 step 7): replaces secrets and IBANs in every string value of an
 * upstream result, and sentences with injection patterns in {@code content[].text} (also embedded
 * text resources) and {@code structuredContent} (ADR-003 "Markierung von Injection"). A Base64 run
 * whose decoded text holds a secret or IBAN is replaced as a whole. Requests are never redacted; S1
 * blocks them instead.
 */
@Component
public class ResponseRedactor {

    public static final String SECRET_MARK = "[REDACTED:SECRET]";
    public static final String IBAN_MARK = "[REDACTED:IBAN]";
    public static final String SECRET = "SECRET_DETECTED";
    public static final String IBAN = "PII_REDACTED";
    public static final String INJECTION = "INJECTION_PATTERN";

    private final SecretDetector secrets = new SecretDetector();
    private final IbanDetector ibans = new IbanDetector();
    private final InjectionMarker injection;

    public ResponseRedactor(InjectionMarker injection) {
        this.injection = injection;
    }

    /**
     * @param result          the redacted copy (the input is not changed)
     * @param counts          reason ⇒ number of replacements, strictest reason first (SECRET, PII, INJECTION)
     * @param injectionHits   injection pattern id ⇒ number of matches, for the audit log
     * @param keyReason       reason code if a secret or IBAN sits in an object key, which cannot be
     *                        replaced safely; otherwise null
     */
    public record Outcome(JsonNode result, Map<String, Integer> counts, Map<String, Integer> injectionHits, String keyReason) {
        public boolean changed() {
            return !counts.isEmpty();
        }

        /** The strictest reason: SECRET_DETECTED before PII_REDACTED before INJECTION_PATTERN. */
        public String reason() {
            return counts.keySet().stream().findFirst().orElse(null);
        }
    }

    private record Mark(int start, int end, boolean secret) {}

    private static final class Tally {
        int secret;
        int iban;
        int injection;
        final Map<String, Integer> hits = new TreeMap<>();
        String keyReason;
    }

    public Outcome redact(JsonNode result) {
        JsonNode copy = result.deepCopy();
        Tally t = new Tally();
        JsonNode redacted = walk(copy, t);
        if (redacted instanceof ObjectNode obj) {
            // Injection marking only where the model reads text (ADR-003, Nr. 5).
            for (JsonNode item : obj.path("content").values()) {
                if (item instanceof ObjectNode o && "text".equals(o.path("type").asString(null)) && o.path("text").isString()) {
                    o.put("text", markInjection(o.get("text").stringValue(), t));
                }
                if (item instanceof ObjectNode o && o.path("resource") instanceof ObjectNode res && res.path("text").isString()) {
                    res.put("text", markInjection(res.get("text").stringValue(), t));
                }
            }
            if (obj.has("structuredContent")) {
                obj.set("structuredContent", markInjectionTree(obj.get("structuredContent"), t));
            }
        }
        Map<String, Integer> counts = new LinkedHashMap<>();
        if (t.secret > 0) {
            counts.put(SECRET, t.secret);
        }
        if (t.iban > 0) {
            counts.put(IBAN, t.iban);
        }
        if (t.injection > 0) {
            counts.put(INJECTION, t.injection);
        }
        return new Outcome(redacted, counts, java.util.Collections.unmodifiableMap(t.hits), t.keyReason);
    }

    private JsonNode walk(JsonNode node, Tally t) {
        if (node.isString()) {
            String text = node.stringValue();
            String out = redactText(text, t);
            return out.equals(text) ? node : StringNode.valueOf(out);
        }
        if (node instanceof ObjectNode obj) {
            for (Map.Entry<String, JsonNode> e : new ArrayList<>(obj.properties())) {
                if (t.keyReason == null && EncodedText.contains(secrets, e.getKey(), 0)) {
                    t.keyReason = SECRET;
                } else if (t.keyReason == null && EncodedText.contains(ibans, e.getKey(), 0)) {
                    t.keyReason = IBAN;
                }
                JsonNode replaced = walk(e.getValue(), t);
                if (replaced != e.getValue()) {
                    obj.set(e.getKey(), replaced);
                }
            }
        } else if (node instanceof ArrayNode arr) {
            for (int i = 0; i < arr.size(); i++) {
                JsonNode replaced = walk(arr.get(i), t);
                if (replaced != arr.get(i)) {
                    arr.set(i, replaced);
                }
            }
        }
        return node;
    }

    private JsonNode markInjectionTree(JsonNode node, Tally t) {
        if (node.isString()) {
            String out = markInjection(node.stringValue(), t);
            return out.equals(node.stringValue()) ? node : StringNode.valueOf(out);
        }
        if (node instanceof ObjectNode obj) {
            for (Map.Entry<String, JsonNode> e : new ArrayList<>(obj.properties())) {
                obj.set(e.getKey(), markInjectionTree(e.getValue(), t));
            }
        } else if (node instanceof ArrayNode arr) {
            for (int i = 0; i < arr.size(); i++) {
                arr.set(i, markInjectionTree(arr.get(i), t));
            }
        }
        return node;
    }

    private String markInjection(String text, Tally t) {
        InjectionMarker.Result r = injection.mark(text);
        if (!r.changed()) {
            return text;
        }
        // Removing invisible characters alone counts as one replacement.
        t.injection += Math.max(1, r.sentences());
        r.hits().forEach((id, n) -> t.hits.merge(id, n, Integer::sum));
        return r.text();
    }

    private String redactText(String text, Tally t) {
        List<Mark> marks = new ArrayList<>();
        secrets.find(text).forEach(s -> marks.add(new Mark(s.start(), s.end(), true)));
        ibans.find(text).forEach(s -> marks.add(new Mark(s.start(), s.end(), false)));
        for (EncodedText.Decoded d : EncodedText.decode(text)) {
            if (EncodedText.contains(secrets, d.text(), 1)) {
                marks.add(new Mark(d.span().start(), d.span().end(), true));
            } else if (EncodedText.contains(ibans, d.text(), 1)) {
                marks.add(new Mark(d.span().start(), d.span().end(), false));
            }
        }
        if (marks.isEmpty()) {
            return text;
        }
        marks.sort(Comparator.comparingInt(Mark::start));
        StringBuilder sb = new StringBuilder();
        int pos = 0;
        int i = 0;
        while (i < marks.size()) {
            Mark m = marks.get(i);
            int end = m.end();
            boolean secret = m.secret();
            // Overlapping findings become one replacement; a secret wins over an IBAN.
            while (++i < marks.size() && marks.get(i).start() < end) {
                end = Math.max(end, marks.get(i).end());
                secret |= marks.get(i).secret();
            }
            sb.append(text, pos, m.start()).append(secret ? SECRET_MARK : IBAN_MARK);
            if (secret) {
                t.secret++;
            } else {
                t.iban++;
            }
            pos = end;
        }
        return sb.append(text, pos, text.length()).toString();
    }
}
