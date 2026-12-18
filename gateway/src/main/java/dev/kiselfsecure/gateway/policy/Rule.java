package dev.kiselfsecure.gateway.policy;

import java.util.Map;
import tools.jackson.databind.JsonNode;

/**
 * One rule (ADR-003). A rule matches a call only if every argument passed is listed in {@code args}
 * and satisfies its condition, and every {@code required} argument is present.
 *
 * <p>Without {@code args}: a {@code deny} rule matches any arguments (block the tool outright); an
 * {@code allow}/{@code approve} rule matches only calls without arguments.
 */
public record Rule(String id, String upstream, String tool, Action action, Map<String, ArgCondition> args) {

    public boolean appliesTo(String upstream, String tool) {
        return this.upstream.equals(upstream) && this.tool.equals(tool);
    }

    public boolean matches(JsonNode arguments) {
        if (arguments != null && !arguments.isNull() && !arguments.isMissingNode() && !arguments.isObject()) {
            return false;
        }
        boolean noArgs = arguments == null || !arguments.isObject() || arguments.isEmpty();
        if (args == null) {
            return action == Action.DENY || noArgs;
        }
        if (!noArgs) {
            for (Map.Entry<String, JsonNode> e : arguments.properties()) {
                ArgCondition c = args.get(e.getKey());
                if (c == null || !c.test(e.getValue())) {
                    return false;
                }
            }
        }
        for (Map.Entry<String, ArgCondition> e : args.entrySet()) {
            if (e.getValue().required() && (noArgs || !arguments.has(e.getKey()))) {
                return false;
            }
        }
        return true;
    }
}
