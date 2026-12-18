package dev.kiselfsecure.gateway.inspection;

import java.util.ArrayList;
import java.util.Comparator;
import java.util.List;
import java.util.Map;
import org.springframework.stereotype.Component;
import tools.jackson.databind.JsonNode;
import tools.jackson.databind.node.ArrayNode;
import tools.jackson.databind.node.ObjectNode;
import tools.jackson.databind.node.StringNode;

/**
 * S3 redaction (architektur.md §4.1 step 7): replaces secrets and IBANs in every string value of an
 * upstream result. A Base64 run whose decoded text holds a finding is replaced as a whole. Requests
 * are never redacted; S1 blocks them instead.
 */
@Component
public class ResponseRedactor {

    public static final String SECRET_MARK = "[REDACTED:SECRET]";
    public static final String IBAN_MARK = "[REDACTED:IBAN]";

    private final SecretDetector secrets = new SecretDetector();
    private final IbanDetector ibans = new IbanDetector();

    /**
     * @param result   the redacted copy (the input is not changed)
     * @param secret   at least one secret was replaced
     * @param iban     at least one IBAN was replaced
     * @param keyReason reason code if sensitive data sits in an object key, which cannot be replaced
     *                  safely; otherwise null
     */
    public record Outcome(JsonNode result, boolean secret, boolean iban, String keyReason) {
        public boolean changed() {
            return secret || iban;
        }
    }

    private record Mark(int start, int end, boolean secret) {}

    public Outcome redact(JsonNode result) {
        JsonNode copy = result.deepCopy();
        boolean[] found = new boolean[4];
        JsonNode redacted = walk(copy, found);
        String keyReason = found[2] ? "SECRET_DETECTED" : found[3] ? "PII_REDACTED" : null;
        return new Outcome(redacted, found[0], found[1], keyReason);
    }

    private JsonNode walk(JsonNode node, boolean[] found) {
        if (node.isString()) {
            String text = node.stringValue();
            String out = redactText(text, found);
            return out.equals(text) ? node : StringNode.valueOf(out);
        }
        if (node instanceof ObjectNode obj) {
            for (Map.Entry<String, JsonNode> e : new ArrayList<>(obj.properties())) {
                if (EncodedText.contains(secrets, e.getKey(), 0)) {
                    found[2] = true;
                } else if (EncodedText.contains(ibans, e.getKey(), 0)) {
                    found[3] = true;
                }
                JsonNode replaced = walk(e.getValue(), found);
                if (replaced != e.getValue()) {
                    obj.set(e.getKey(), replaced);
                }
            }
        } else if (node instanceof ArrayNode arr) {
            for (int i = 0; i < arr.size(); i++) {
                JsonNode replaced = walk(arr.get(i), found);
                if (replaced != arr.get(i)) {
                    arr.set(i, replaced);
                }
            }
        }
        return node;
    }

    String redactText(String text, boolean[] found) {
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
            found[secret ? 0 : 1] = true;
            pos = end;
        }
        return sb.append(text, pos, text.length()).toString();
    }
}
