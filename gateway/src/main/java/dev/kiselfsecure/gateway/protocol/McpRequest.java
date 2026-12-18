package dev.kiselfsecure.gateway.protocol;

import tools.jackson.databind.JsonNode;

/**
 * A validated JSON-RPC request. {@code id} is returned unchanged (0, negative numbers and strings
 * are normal ids, architektur.md §4.2a); {@code null} for notifications.
 */
public record McpRequest(JsonNode id, String method, JsonNode params) {

    public boolean isNotification() {
        return id == null;
    }

    public String toolName() {
        return params.path("name").isString() ? params.get("name").stringValue() : null;
    }

    public JsonNode arguments() {
        return params.get("arguments");
    }
}
