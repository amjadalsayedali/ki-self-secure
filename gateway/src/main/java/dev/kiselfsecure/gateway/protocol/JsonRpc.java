package dev.kiselfsecure.gateway.protocol;

import dev.kiselfsecure.gateway.support.Json;
import tools.jackson.databind.JsonNode;
import tools.jackson.databind.node.ObjectNode;

/** Builders for JSON-RPC responses and MCP results produced by the firewall itself. */
public final class JsonRpc {

    private JsonRpc() {}

    public static ObjectNode success(JsonNode id, JsonNode result) {
        ObjectNode r = Json.object();
        r.put("jsonrpc", "2.0");
        r.set("id", id);
        r.set("result", result);
        return r;
    }

    public static ObjectNode error(JsonNode id, int code, String message, JsonNode data) {
        ObjectNode r = Json.object();
        r.put("jsonrpc", "2.0");
        // JSON-RPC 2.0: id is null if it could not be determined.
        r.set("id", id);
        ObjectNode err = r.putObject("error");
        err.put("code", code);
        err.put("message", message);
        if (data != null) {
            err.set("data", data);
        }
        return r;
    }

    /** Sets {@code resultType} and replaces {@code _meta} with the firewall's serverInfo (architektur.md §4.2a). */
    public static ObjectNode complete(ObjectNode result) {
        result.put("resultType", "complete");
        result.remove("_meta");
        result.putObject("_meta").putObject(Mcp.META_SERVER_INFO)
                .put("name", Mcp.SERVER_NAME)
                .put("title", Mcp.SERVER_TITLE)
                .put("version", Mcp.SERVER_VERSION);
        return result;
    }

    /** CallToolResult with {@code isError: true}; the model sees the text. */
    public static ObjectNode toolError(String text) {
        ObjectNode r = Json.object();
        r.putArray("content").addObject().put("type", "text").put("text", text);
        r.put("isError", true);
        return complete(r);
    }

    public static String blockedMessage(String ruleId, String reason) {
        StringBuilder sb = new StringBuilder("Blocked by KI Self-Secure (");
        if (ruleId != null) {
            sb.append("rule: ").append(ruleId).append(", ");
        }
        sb.append("reason: ").append(reason).append(')');
        return sb.toString();
    }
}
