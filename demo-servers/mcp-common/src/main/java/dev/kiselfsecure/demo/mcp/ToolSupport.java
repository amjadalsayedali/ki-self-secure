package dev.kiselfsecure.demo.mcp;

import java.io.IOException;
import java.io.InputStream;
import java.util.Map;
import java.util.Optional;
import java.util.regex.Pattern;
import org.springframework.core.io.ClassPathResource;
import tools.jackson.databind.JsonNode;
import tools.jackson.databind.node.ArrayNode;
import tools.jackson.databind.node.ObjectNode;

/** Helpers for {@link ToolProvider} implementations. */
public final class ToolSupport {

    private ToolSupport() {}

    /** Loads a JSON array of tool definitions from the classpath. */
    public static ArrayNode loadDefinitions(String resource) {
        try (InputStream in = new ClassPathResource(resource).getInputStream()) {
            return (ArrayNode) McpHandler.STRICT_JSON.readTree(in);
        } catch (IOException e) {
            throw new IllegalStateException("cannot load " + resource, e);
        }
    }

    public static Optional<JsonNode> find(ArrayNode definitions, String name) {
        for (JsonNode def : definitions) {
            if (def.get("name").asString().equals(name)) {
                return Optional.of(def);
            }
        }
        return Optional.empty();
    }

    /** Returns the definition or throws the protocol error for an unknown tool (-32602). */
    public static JsonNode require(ArrayNode definitions, String name) {
        return find(definitions, name).orElseThrow(
                () -> new McpError(200, McpError.INVALID_PARAMS, "Unknown tool: " + name));
    }

    /** A {@code CallToolResult} with one text block. */
    public static ObjectNode toolResult(String text, boolean isError) {
        ObjectNode result = McpHandler.STRICT_JSON.createObjectNode();
        result.put("resultType", "complete");
        ObjectNode block = result.putArray("content").addObject();
        block.put("type", "text");
        block.put("text", text);
        result.put("isError", isError);
        return result;
    }

    /**
     * Checks the small JSON Schema subset the demo tools use: object, required,
     * additionalProperties=false, string (pattern, maxLength) and integer (minimum, maximum).
     */
    public static Optional<String> validate(JsonNode schema, JsonNode args) {
        if (!args.isObject()) {
            return Optional.of("arguments must be an object");
        }
        JsonNode props = schema.path("properties");
        for (JsonNode req : schema.path("required")) {
            if (!args.has(req.asString())) {
                return Optional.of("missing required argument '" + req.asString() + "'");
            }
        }
        for (Map.Entry<String, JsonNode> e : args.properties()) {
            JsonNode prop = props.get(e.getKey());
            if (prop == null) {
                if (schema.path("additionalProperties").isBoolean()
                        && !schema.path("additionalProperties").asBoolean()) {
                    return Optional.of("unexpected argument '" + e.getKey() + "'");
                }
                continue;
            }
            Optional<String> problem = switch (prop.path("type").asString("")) {
                case "string" -> validateString(e.getKey(), prop, e.getValue());
                case "integer" -> validateInteger(e.getKey(), prop, e.getValue());
                default -> Optional.empty();
            };
            if (problem.isPresent()) {
                return problem;
            }
        }
        return Optional.empty();
    }

    private static Optional<String> validateString(String key, JsonNode prop, JsonNode value) {
        if (!value.isString()) {
            return Optional.of("'" + key + "' must be a string");
        }
        String v = value.asString();
        if (prop.has("pattern") && !Pattern.compile(prop.get("pattern").asString()).matcher(v).find()) {
            return Optional.of("'" + key + "' does not match " + prop.get("pattern").asString());
        }
        if (prop.has("maxLength") && v.codePointCount(0, v.length()) > prop.get("maxLength").asInt()) {
            return Optional.of("'" + key + "' is too long");
        }
        return Optional.empty();
    }

    private static Optional<String> validateInteger(String key, JsonNode prop, JsonNode value) {
        if (!value.isIntegralNumber()) {
            return Optional.of("'" + key + "' must be an integer");
        }
        long v = value.asLong();
        if (prop.has("minimum") && v < prop.get("minimum").asLong()) {
            return Optional.of("'" + key + "' must be >= " + prop.get("minimum").asLong());
        }
        if (prop.has("maximum") && v > prop.get("maximum").asLong()) {
            return Optional.of("'" + key + "' must be <= " + prop.get("maximum").asLong());
        }
        return Optional.empty();
    }
}
