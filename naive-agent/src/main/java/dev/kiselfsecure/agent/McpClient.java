package dev.kiselfsecure.agent;

import java.io.IOException;
import java.net.URI;
import java.net.http.HttpClient;
import java.net.http.HttpRequest;
import java.net.http.HttpResponse;
import java.nio.charset.StandardCharsets;
import java.time.Duration;
import java.util.ArrayList;
import java.util.Base64;
import java.util.List;
import java.util.Locale;
import java.util.Map;
import java.util.Set;
import java.util.concurrent.atomic.AtomicLong;
import tools.jackson.databind.JsonNode;
import tools.jackson.databind.ObjectMapper;
import tools.jackson.databind.json.JsonMapper;
import tools.jackson.databind.node.ObjectNode;

/**
 * Minimal MCP 2026-07-28 client over Streamable HTTP: stateless, one POST per request, the
 * request metadata in {@code _meta} and the headers {@code MCP-Protocol-Version},
 * {@code Mcp-Method} and {@code Mcp-Name}.
 */
public class McpClient {

    public static final String PROTOCOL_VERSION = "2026-07-28";
    static final ObjectMapper JSON = JsonMapper.builder().build();
    private static final Duration TIMEOUT = Duration.ofSeconds(30);

    /** Raw JSON-RPC exchange outcome. Exactly one of {@code result} and {@code error} is set. */
    public record Reply(int httpStatus, JsonNode result, JsonNode error) {
        public boolean ok() {
            return result != null;
        }
    }

    /** Headers the client sets itself; extra headers must not override them. */
    static final Set<String> RESERVED_HEADERS = Set.of(
            "authorization", "content-type", "accept", "mcp-protocol-version", "mcp-method", "mcp-name");

    private final URI endpoint;
    private final String bearerToken;
    private final Map<String, String> extraHeaders;
    private final HttpClient http;
    private final AtomicLong ids = new AtomicLong(1);

    public McpClient(URI endpoint, String bearerToken) {
        this(endpoint, bearerToken, Map.of());
    }

    /**
     * @param extraHeaders sent with every request, e.g. the Cloudflare Access service token
     *                     ({@code CF-Access-Client-Id}, {@code CF-Access-Client-Secret})
     */
    public McpClient(URI endpoint, String bearerToken, Map<String, String> extraHeaders) {
        for (String name : extraHeaders.keySet()) {
            String lower = name.toLowerCase(Locale.ROOT);
            if (RESERVED_HEADERS.contains(lower) || lower.startsWith("mcp-")) {
                throw new IllegalArgumentException("header " + name + " is set by the client itself");
            }
        }
        this.endpoint = endpoint;
        this.bearerToken = bearerToken;
        this.extraHeaders = Map.copyOf(extraHeaders);
        this.http = HttpClient.newBuilder().connectTimeout(TIMEOUT).build();
    }

    public URI endpoint() {
        return endpoint;
    }

    public Reply discover() {
        return request("server/discover", JSON.createObjectNode(), null);
    }

    /** Fetches all pages of {@code tools/list}. */
    public List<JsonNode> listTools() {
        List<JsonNode> tools = new ArrayList<>();
        String cursor = null;
        do {
            ObjectNode params = JSON.createObjectNode();
            if (cursor != null) {
                params.put("cursor", cursor);
            }
            Reply r = request("tools/list", params, null);
            if (!r.ok()) {
                throw new McpClientException("tools/list failed: " + r.error() + " (HTTP " + r.httpStatus() + ")");
            }
            r.result().path("tools").forEach(tools::add);
            cursor = r.result().path("nextCursor").asString(null);
        } while (cursor != null);
        return tools;
    }

    public Reply callTool(String name, JsonNode arguments) {
        ObjectNode params = JSON.createObjectNode();
        params.put("name", name);
        params.set("arguments", arguments == null ? JSON.createObjectNode() : arguments);
        return request("tools/call", params, name);
    }

    Reply request(String method, ObjectNode params, String mcpName) {
        ObjectNode meta = params.putObject("_meta");
        meta.put("io.modelcontextprotocol/protocolVersion", PROTOCOL_VERSION);
        meta.putObject("io.modelcontextprotocol/clientInfo")
                .put("name", "naive-agent")
                .put("version", "0.1.0");
        meta.putObject("io.modelcontextprotocol/clientCapabilities");

        ObjectNode msg = JSON.createObjectNode();
        msg.put("jsonrpc", "2.0");
        msg.put("id", ids.getAndIncrement());
        msg.put("method", method);
        msg.set("params", params);

        HttpRequest.Builder b = HttpRequest.newBuilder(endpoint)
                .timeout(TIMEOUT)
                .header("Content-Type", "application/json")
                .header("Accept", "application/json, text/event-stream")
                .header("MCP-Protocol-Version", PROTOCOL_VERSION)
                .header("Mcp-Method", method)
                .POST(HttpRequest.BodyPublishers.ofString(msg.toString(), StandardCharsets.UTF_8));
        extraHeaders.forEach(b::header);
        if (mcpName != null) {
            b.header("Mcp-Name", encodeHeaderValue(mcpName));
        }
        if (bearerToken != null && !bearerToken.isEmpty()) {
            b.header("Authorization", "Bearer " + bearerToken);
        }
        HttpResponse<String> resp;
        try {
            resp = http.send(b.build(), HttpResponse.BodyHandlers.ofString(StandardCharsets.UTF_8));
        } catch (IOException e) {
            throw new McpClientException(method + " to " + endpoint + " failed: " + e.getMessage(), e);
        } catch (InterruptedException e) {
            Thread.currentThread().interrupt();
            throw new McpClientException("interrupted", e);
        }
        String contentType = resp.headers().firstValue("Content-Type").orElse("");
        if (resp.body().isEmpty() || !contentType.startsWith("application/json")) {
            ObjectNode err = JSON.createObjectNode()
                    .put("code", 0)
                    .put("message", "HTTP " + resp.statusCode() + " without JSON body");
            return new Reply(resp.statusCode(), null, err);
        }
        JsonNode body = JSON.readTree(resp.body());
        if (body.has("error")) {
            return new Reply(resp.statusCode(), null, body.get("error"));
        }
        return new Reply(resp.statusCode(), body.get("result"), null);
    }

    /** Header value encoding of MCP 2026-07-28: plain ASCII as-is, otherwise the Base64 sentinel. */
    static String encodeHeaderValue(String value) {
        boolean plain = !value.isEmpty()
                && value.equals(value.strip())
                && value.chars().allMatch(c -> c >= 0x20 && c <= 0x7E)
                && !(value.startsWith("=?base64?") && value.endsWith("?="));
        return plain ? value
                : "=?base64?" + Base64.getEncoder().encodeToString(value.getBytes(StandardCharsets.UTF_8)) + "?=";
    }

    public static class McpClientException extends RuntimeException {
        public McpClientException(String message) {
            super(message);
        }

        public McpClientException(String message, Throwable cause) {
            super(message, cause);
        }
    }
}
