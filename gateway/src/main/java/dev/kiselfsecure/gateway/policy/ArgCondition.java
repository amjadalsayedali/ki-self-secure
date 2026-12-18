package dev.kiselfsecure.gateway.policy;

import com.google.re2j.Pattern;
import java.util.List;
import tools.jackson.databind.JsonNode;

/**
 * Condition on one argument (ADR-003): {@code maxLength} first, then {@code matches} (RE2J, always
 * fully anchored), {@code equals}, {@code in}; {@code any} allows any value. For arrays every element
 * must satisfy the condition.
 */
public record ArgCondition(boolean required, Integer maxLength, Pattern matches, String equalsValue,
                           List<String> in, boolean any) {

    public boolean test(JsonNode value) {
        if (value.isArray()) {
            if (value.isEmpty()) {
                return !required;
            }
            for (JsonNode element : value.values()) {
                if (!testScalar(element)) {
                    return false;
                }
            }
            return true;
        }
        return testScalar(value);
    }

    private boolean testScalar(JsonNode value) {
        String text;
        if (value.isString()) {
            text = value.stringValue();
        } else if (value.isNumber() || value.isBoolean()) {
            text = value.asString();
        } else {
            // null, objects and nested arrays only pass an explicit "any".
            return any && (maxLength == null || value.toString().length() <= maxLength);
        }
        if (maxLength != null && text.codePointCount(0, text.length()) > maxLength) {
            return false;
        }
        if (any) {
            return true;
        }
        if (matches != null && !matches.matches(text)) {
            return false;
        }
        if (equalsValue != null && !equalsValue.equals(text)) {
            return false;
        }
        return in == null || in.contains(text);
    }
}
