package dev.kiselfsecure.demo.mcp;

import java.net.URI;
import java.net.http.HttpClient;
import java.net.http.HttpRequest;
import java.net.http.HttpResponse;
import java.nio.charset.StandardCharsets;
import java.util.LinkedHashMap;
import java.util.Map;
import tools.jackson.databind.JsonNode;
import tools.jackson.databind.ObjectMapper;
import tools.jackson.databind.json.JsonMapper;
import tools.jackson.databind.node.ObjectNode;

/** Raw HTTP helper for the endpoint tests: full control over headers and body bytes. */
public final class McpTestClient {

    public static final ObjectMapper JSON = JsonMapper.builder().build();

    public record Response(int status, HttpResponse<String> raw) {
        public JsonNode json() {
            return JSON.readTree(raw.body());
        }

        public JsonNode result() {
            return json().get("result");
        }

        public int errorCode() {
            return json().path("error").path("code").asInt();
        }
    }

    private final HttpClient http = HttpClient.newHttpClient();
    private final URI endpoint;

    public McpTestClient(int port) {
        this.endpoint = URI.create("http://127.0.0.1:" + port + "/mcp");
    }

    public static ObjectNode meta(String version) {
        ObjectNode meta = JSON.createObjectNode();
        meta.put(McpHandler.META_PROTOCOL_VERSION, version);
        meta.putObject("io.modelcontextprotocol/clientInfo").put("name", "test").put("version", "1");
        meta.putObject(McpHandler.META_CLIENT_CAPABILITIES);
        return meta;
    }

    public static String request(Object id, String method, ObjectNode params) {
        ObjectNode msg = JSON.createObjectNode();
        msg.put("jsonrpc", "2.0");
        if (id instanceof Integer i) {
            msg.put("id", i);
        } else if (id != null) {
            msg.put("id", id.toString());
        }
        msg.put("method", method);
        if (params != null) {
            msg.set("params", params);
        }
        return msg.toString();
    }

    public static Map<String, String> headers(String method, String name) {
        Map<String, String> h = new LinkedHashMap<>();
        h.put("Content-Type", "application/json");
        h.put("Accept", "application/json, text/event-stream");
        h.put("MCP-Protocol-Version", McpHandler.PROTOCOL_VERSION);
        h.put("Mcp-Method", method);
        if (name != null) {
            h.put("Mcp-Name", name);
        }
        return h;
    }

    /** A correct request with matching headers and _meta. */
    public Response call(String method, ObjectNode params) {
        ObjectNode p = params == null ? JSON.createObjectNode() : params;
        p.set("_meta", meta(McpHandler.PROTOCOL_VERSION));
        String name = p.has("name") ? p.get("name").asString() : null;
        return post(headers(method, name), request(1, method, p));
    }

    public Response callTool(String tool, String argumentsJson) {
        ObjectNode p = JSON.createObjectNode();
        p.put("name", tool);
        p.set("arguments", JSON.readTree(argumentsJson));
        return call("tools/call", p);
    }

    public Response post(Map<String, String> headers, String body) {
        return send("POST", headers, body.getBytes(StandardCharsets.UTF_8));
    }

    public Response send(String method, Map<String, String> headers, byte[] body) {
        HttpRequest.Builder b = HttpRequest.newBuilder(endpoint)
                .method(method, body == null ? HttpRequest.BodyPublishers.noBody() : HttpRequest.BodyPublishers.ofByteArray(body));
        headers.forEach(b::header);
        try {
            HttpResponse<String> r = http.send(b.build(), HttpResponse.BodyHandlers.ofString(StandardCharsets.UTF_8));
            return new Response(r.statusCode(), r);
        } catch (Exception e) {
            throw new IllegalStateException(e);
        }
    }
}
